//! What a caller may do, decided by the Cedar policies in `policies/`.
//!
//! Handlers ask [`AuthService::authorize`], or [`authorize`] where there is no
//! service at hand. Anything that no policy permits is denied, and so is a
//! request that a policy fails to evaluate.

use std::collections::{HashMap, HashSet};
use std::fmt::Display;
use std::future::Future;
use std::str::FromStr;
use std::sync::LazyLock;

use cedar_policy::{
    Authorizer, Context, Decision, Effect, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicyId, PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use chrono::{DateTime, Utc};
use cip_storage::{AuthMethod, Role, StorageError, TwinStore};
use uuid::Uuid;

use crate::{AuthContext, AuthError, AuthService, Credential, SessionInfo};

const SCHEMA: &str = include_str!("../policies/schema.cedarschema");
const POLICY_FILES: &[(&str, &str)] = &[
    ("roles", include_str!("../policies/roles.cedar")),
    ("limits", include_str!("../policies/limits.cedar")),
    ("step_up", include_str!("../policies/step_up.cedar")),
];

static POLICIES: LazyLock<Result<Policies, String>> =
    LazyLock::new(|| Policies::load(SCHEMA, POLICY_FILES));

macro_rules! actions {
    ($($action:ident = $name:literal,)*) => {
        /// Everything a caller can ask for. The names are those in the schema.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Action {
            $($action,)*
        }

        impl Action {
            pub const ALL: &'static [Self] = &[$(Self::$action,)*];

            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$action => $name,)*
                }
            }
        }
    };
}

actions! {
    ReadProfile = "readProfile",
    ReadOverview = "readOverview",
    ReadInventory = "readInventory",
    ExportInventory = "exportInventory",
    ReadAlerts = "readAlerts",
    ReadEvents = "readEvents",
    ReadScans = "readScans",
    ReadSchedules = "readSchedules",
    AcknowledgeAlert = "acknowledgeAlert",
    RunScan = "runScan",
    CreateSchedule = "createSchedule",
    DeleteSchedule = "deleteSchedule",
    ListWebhooks = "listWebhooks",
    CreateWebhook = "createWebhook",
    DeleteWebhook = "deleteWebhook",
    ListApiKeys = "listApiKeys",
    CreateApiKey = "createApiKey",
    RevokeApiKey = "revokeApiKey",
    ListPasskeys = "listPasskeys",
    RegisterPasskey = "registerPasskey",
    DeletePasskey = "deletePasskey",
    LinkSsoIdentity = "linkSsoIdentity",
    ListRecoveryCodes = "listRecoveryCodes",
    GenerateRecoveryCodes = "generateRecoveryCodes",
}

impl Action {
    /// Why a caller is refused whom no role would help.
    fn refusal(self) -> &'static str {
        match self {
            Self::RegisterPasskey => "passkey registration requires a user session",
            Self::ListPasskeys
            | Self::DeletePasskey
            | Self::ListRecoveryCodes
            | Self::GenerateRecoveryCodes => "user session required",
            Self::LinkSsoIdentity => "linking an SSO identity requires a user session",
            _ => "not allowed",
        }
    }
}

/// What an action is about to touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    /// Something that belongs to the tenant as a whole.
    TenantData { tenant: Uuid },
    /// The ways in which one user signs in.
    Account { tenant: Uuid, owner: Option<Uuid> },
}

impl Resource {
    /// What `action` touches when callers work with what is theirs.
    pub fn own(ctx: &AuthContext, action: Action) -> Self {
        match action {
            Action::ListPasskeys
            | Action::RegisterPasskey
            | Action::DeletePasskey
            | Action::LinkSsoIdentity
            | Action::ListRecoveryCodes
            | Action::GenerateRecoveryCodes => Self::Account {
                tenant: ctx.tenant_id,
                owner: ctx.user_id,
            },
            _ => Self::TenantData {
                tenant: ctx.tenant_id,
            },
        }
    }
}

/// Checks the embedded policies, so that a bad one stops the service at startup.
pub fn check_policies() -> Result<(), String> {
    policies().map(|_| ())
}

fn policies() -> Result<&'static Policies, String> {
    POLICIES
        .as_ref()
        .map_err(|e| format!("invalid authorization policies: {e}"))
}

/// Asks the policies without looking anything up. Actions that may need a recent
/// passkey login belong in [`AuthService::authorize`]: here they are refused to
/// every user without one, even to users who have no passkey.
pub fn authorize(ctx: &AuthContext, action: Action, resource: &Resource) -> Result<(), AuthError> {
    Question {
        ctx: ctx.clone(),
        action,
        resource: *resource,
        now: Utc::now(),
        passkeys_enabled: true,
        has_passkey: None,
    }
    .answer()
}

impl AuthService {
    /// Asks the policies whether `ctx` may do `action` to `resource`. Looks up
    /// whether the user has a passkey if the answer depends on it.
    pub async fn authorize(
        &self,
        store: &dyn TwinStore,
        ctx: &AuthContext,
        action: Action,
        resource: &Resource,
    ) -> Result<(), AuthError> {
        let question = Question {
            ctx: ctx.clone(),
            action,
            resource: *resource,
            now: (self.clock)(),
            passkeys_enabled: self.passkeys.is_some(),
            has_passkey: None,
        };
        let user_id = ctx.user_id;
        question
            .answer_with(async {
                match user_id {
                    Some(id) => Ok(!store.list_passkeys_for_user(id).await?.is_empty()),
                    None => Ok(false),
                }
            })
            .await
    }
}

#[derive(Clone)]
struct Question {
    ctx: AuthContext,
    action: Action,
    resource: Resource,
    now: DateTime<Utc>,
    passkeys_enabled: bool,
    has_passkey: Option<bool>,
}

impl Question {
    fn answer(&self) -> Result<(), AuthError> {
        let answer = policies().and_then(|policies| match policies.decide(self)? {
            Verdict::Allowed => Ok(None),
            Verdict::Denied(denials) => policies.explain(self, &denials).map(Some),
        });
        match answer {
            Ok(None) => Ok(()),
            Ok(Some(refusal)) => Err(refusal),
            Err(e) => {
                tracing::error!(
                    action = self.action.name(),
                    tenant_id = %self.ctx.tenant_id,
                    "denied a request that the policies could not decide: {e}"
                );
                Err(AuthError::Internal(
                    "the authorization policies could not be evaluated".to_string(),
                ))
            }
        }
    }

    /// Awaits `has_passkey` only if the answer depends on it. Not knowing means no.
    async fn answer_with(
        mut self,
        has_passkey: impl Future<Output = Result<bool, StorageError>>,
    ) -> Result<(), AuthError> {
        let answer = self.answer();
        if !matches!(answer, Err(AuthError::StepUpRequired)) {
            return answer;
        }
        let known = has_passkey.await;
        self.has_passkey = Some(known.map_err(|e| AuthError::Internal(e.to_string()))?);
        self.answer()
    }

    /// The same question right after a passkey login.
    fn stepped_up(&self) -> Self {
        let mut question = self.clone();
        if let Credential::Session(session) = &mut question.ctx.credential {
            *session = SessionInfo {
                method: AuthMethod::Passkey,
                authenticated_at: self.now,
                ..*session
            };
        }
        question
    }
}

enum Verdict {
    Allowed,
    /// With the limits that were hit. None: nothing permits the action.
    Denied(Vec<Denial>),
}

/// The `@denial` of a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Denial {
    AnotherTenant,
    DemoReadOnly,
    ApiKeyCannotManageApiKeys,
    StepUpRequired,
}

impl Denial {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "another_tenant" => Some(Self::AnotherTenant),
            "demo_read_only" => Some(Self::DemoReadOnly),
            "api_key_cannot_manage_api_keys" => Some(Self::ApiKeyCannotManageApiKeys),
            "step_up_required" => Some(Self::StepUpRequired),
            _ => None,
        }
    }
}

struct Policies {
    schema: Schema,
    set: PolicySet,
    denials: HashMap<PolicyId, Denial>,
}

fn text(error: impl Display) -> String {
    error.to_string()
}

fn uid(kind: &str, id: impl Display) -> Result<EntityUid, String> {
    let kind = EntityTypeName::from_str(kind).map_err(text)?;
    Ok(EntityUid::from_type_name_and_id(
        kind,
        EntityId::new(id.to_string()),
    ))
}

fn entity(
    uid: EntityUid,
    attributes: Vec<(&str, RestrictedExpression)>,
    parents: Vec<EntityUid>,
) -> Result<Entity, String> {
    let attributes: HashMap<_, _> = attributes
        .into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect();
    Entity::new(uid, attributes, HashSet::from_iter(parents)).map_err(text)
}

impl Policies {
    fn load(schema: &str, files: &[(&str, &str)]) -> Result<Self, String> {
        let schema = Schema::from_str(schema).map_err(|e| format!("schema: {e}"))?;
        let mut set = PolicySet::new();
        let mut denials = HashMap::new();
        for (file, source) in files {
            let parsed = PolicySet::from_str(source).map_err(|e| format!("{file}: {e}"))?;
            if parsed.templates().next().is_some() {
                return Err(format!("{file}: templates are not supported"));
            }
            for (n, policy) in parsed.policies().enumerate() {
                // The parser numbers the policies of every file from 0.
                let id = PolicyId::new(format!("{file}#{}", n + 1));
                if policy.effect() == Effect::Forbid {
                    let denial = policy
                        .annotation("denial")
                        .and_then(Denial::parse)
                        .ok_or_else(|| format!("{id}: a forbid needs a known @denial"))?;
                    denials.insert(id.clone(), denial);
                }
                set.add(policy.new_id(id)).map_err(text)?;
            }
        }
        // Warnings count too: they point at policies that can never apply.
        let checked = Validator::new(schema.clone()).validate(&set, ValidationMode::Strict);
        let problems: Vec<String> = checked
            .validation_errors()
            .map(text)
            .chain(checked.validation_warnings().map(text))
            .collect();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }

        let groups: HashSet<_> = schema.action_groups().collect();
        let declared: HashSet<_> = schema
            .actions()
            .filter(|action| !groups.contains(action))
            .cloned()
            .collect();
        let known = Action::ALL
            .iter()
            .map(|action| uid("Action", action.name()))
            .collect::<Result<HashSet<_>, _>>()?;
        if let Some(action) = declared.symmetric_difference(&known).next() {
            return Err(format!("{action} is not in both the schema and the code"));
        }
        Ok(Self {
            schema,
            set,
            denials,
        })
    }

    fn decide(&self, question: &Question) -> Result<Verdict, String> {
        let (request, entities) = self.request(question)?;
        let response = Authorizer::new().is_authorized(&request, &self.set, &entities);
        // Cedar skips a policy that fails, which could be the one that forbids.
        let errors: Vec<String> = response.diagnostics().errors().map(text).collect();
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(match response.decision() {
            Decision::Allow => Verdict::Allowed,
            Decision::Deny => Verdict::Denied(
                response
                    .diagnostics()
                    .reason()
                    .filter_map(|id| self.denials.get(id).copied())
                    .collect(),
            ),
        })
    }

    /// The error for a denied request: the first reason that the caller cannot
    /// do anything about, or else what would help.
    fn explain(&self, question: &Question, denials: &[Denial]) -> Result<AuthError, String> {
        if denials.contains(&Denial::AnotherTenant) {
            return Ok(AuthError::Forbidden(
                "this belongs to another tenant".to_string(),
            ));
        }
        if denials.contains(&Denial::DemoReadOnly) {
            return Ok(AuthError::DemoReadOnly);
        }
        if denials.contains(&Denial::ApiKeyCannotManageApiKeys) {
            return Ok(AuthError::Forbidden(
                "API keys cannot create or revoke API keys; sign in as an admin user".to_string(),
            ));
        }
        let mut question = question.clone();
        if denials.contains(&Denial::StepUpRequired) {
            // Not worth asking for if the answer would still be no.
            question = question.stepped_up();
            if matches!(self.decide(&question)?, Verdict::Allowed) {
                return Ok(AuthError::StepUpRequired);
            }
        }
        let current = question.ctx.role;
        for role in [Role::Operator, Role::Admin] {
            question.ctx.role = role;
            if role > current && matches!(self.decide(&question)?, Verdict::Allowed) {
                return Ok(AuthError::Forbidden(format!(
                    "role '{}' required (current: '{}')",
                    role.as_str(),
                    current.as_str()
                )));
            }
        }
        Ok(AuthError::Forbidden(question.action.refusal().to_string()))
    }

    fn request(&self, question: &Question) -> Result<(Request, Entities), String> {
        let ctx = &question.ctx;
        let tenant = |id: Uuid| uid("Tenant", id).map(RestrictedExpression::new_entity_uid);
        let long = RestrictedExpression::new_long;
        let bool = RestrictedExpression::new_bool;

        let mut attributes = vec![
            ("tenant", tenant(ctx.tenant_id)?),
            ("readOnly", bool(ctx.is_demo_readonly)),
        ];
        let principal = match &ctx.credential {
            Credential::Session(session) => {
                let method = session.method.as_str().to_string();
                let at = session.authenticated_at.timestamp();
                let session = RestrictedExpression::new_record([
                    (
                        "method".to_string(),
                        RestrictedExpression::new_string(method),
                    ),
                    ("authenticatedAt".to_string(), long(at)),
                ]);
                attributes.push(("session", session.map_err(text)?));
                uid("User", ctx.user_id.ok_or("a session without a user")?)?
            }
            Credential::ApiKey { id } => uid("ApiKey", id)?,
            Credential::Anonymous => uid("Anonymous", "anonymous")?,
        };

        let (resource, about) = match question.resource {
            Resource::TenantData { tenant: id } => {
                (uid("TenantData", id)?, vec![("tenant", tenant(id)?)])
            }
            Resource::Account { tenant: id, owner } => {
                let mut about = vec![("tenant", tenant(id)?)];
                if let Some(owner) = owner {
                    let owner = uid("User", owner)?;
                    about.push(("owner", RestrictedExpression::new_entity_uid(owner)));
                }
                let name = owner.map_or_else(|| "none".to_string(), |id| id.to_string());
                (uid("Account", name)?, about)
            }
        };

        let role = |role: Role| uid("Role", role.as_str());
        let entities = Entities::from_entities(
            [
                entity(role(Role::Viewer)?, vec![], vec![])?,
                entity(role(Role::Operator)?, vec![], vec![role(Role::Viewer)?])?,
                entity(role(Role::Admin)?, vec![], vec![role(Role::Operator)?])?,
                entity(principal.clone(), attributes, vec![role(ctx.role)?])?,
                entity(resource.clone(), about, vec![])?,
            ],
            Some(&self.schema),
        )
        .map_err(text)?;

        let mut facts = vec![
            ("now".to_string(), long(question.now.timestamp())),
            (
                "passkeysEnabled".to_string(),
                bool(question.passkeys_enabled),
            ),
        ];
        if let Some(has_passkey) = question.has_passkey {
            facts.push(("hasPasskey".to_string(), bool(has_passkey)));
        }
        let request = Request::new(
            principal,
            uid("Action", question.action.name())?,
            resource,
            Context::from_pairs(facts).map_err(text)?,
            Some(&self.schema),
        )
        .map_err(text)?;
        Ok((request, entities))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    fn caller(credential: Credential, role: Role) -> AuthContext {
        AuthContext {
            tenant_id: Uuid::new_v4(),
            tenant_slug: "acme".to_string(),
            user_id: matches!(credential, Credential::Session(_)).then(Uuid::new_v4),
            email: None,
            role,
            is_demo_readonly: false,
            credential,
        }
    }

    fn session(method: AuthMethod, authenticated_at: DateTime<Utc>) -> Credential {
        Credential::Session(SessionInfo {
            id: Uuid::new_v4(),
            method,
            authenticated_at,
        })
    }

    fn question(ctx: AuthContext, action: Action) -> Question {
        Question {
            resource: Resource::own(&ctx, action),
            ctx,
            action,
            now: Utc::now(),
            passkeys_enabled: true,
            has_passkey: Some(false),
        }
    }

    /// What the role checks in the handlers were before there were policies.
    #[derive(Clone, Copy, PartialEq)]
    enum Rule {
        SignedIn,
        /// `require_role`
        Role(Role),
        /// `require_write`
        Write(Role),
        /// A user id is needed, and nothing else.
        User(&'static str),
    }

    const RULES: &[(Action, Rule)] = &[
        (Action::ReadProfile, Rule::SignedIn),
        (Action::ReadOverview, Rule::SignedIn),
        (Action::ReadInventory, Rule::SignedIn),
        (Action::ExportInventory, Rule::SignedIn),
        (Action::ReadAlerts, Rule::SignedIn),
        (Action::ReadEvents, Rule::SignedIn),
        (Action::ReadScans, Rule::SignedIn),
        (Action::ReadSchedules, Rule::SignedIn),
        (Action::AcknowledgeAlert, Rule::Write(Role::Operator)),
        (Action::RunScan, Rule::Write(Role::Operator)),
        (Action::CreateSchedule, Rule::Write(Role::Operator)),
        (Action::DeleteSchedule, Rule::Write(Role::Operator)),
        (Action::ListWebhooks, Rule::Role(Role::Admin)),
        (Action::CreateWebhook, Rule::Write(Role::Admin)),
        (Action::DeleteWebhook, Rule::Write(Role::Admin)),
        (Action::ListApiKeys, Rule::Role(Role::Admin)),
        (Action::CreateApiKey, Rule::Write(Role::Admin)),
        (Action::RevokeApiKey, Rule::Write(Role::Admin)),
        (Action::ListPasskeys, Rule::User("user session required")),
        (
            Action::RegisterPasskey,
            Rule::User("passkey registration requires a user session"),
        ),
        (Action::DeletePasskey, Rule::User("user session required")),
        (
            Action::LinkSsoIdentity,
            Rule::User("linking an SSO identity requires a user session"),
        ),
        (Action::ListRecoveryCodes, Rule::User("user session required")),
        (
            Action::GenerateRecoveryCodes,
            Rule::User("user session required"),
        ),
    ];

    #[test]
    fn policies_answer_like_the_role_checks_they_replaced() {
        let mut covered: Vec<_> = RULES.iter().map(|(action, _)| action.name()).collect();
        let mut all: Vec<_> = Action::ALL.iter().map(|a| a.name()).collect();
        covered.sort_unstable();
        all.sort_unstable();
        assert_eq!(covered, all);

        let mut callers = Vec::new();
        for role in [Role::Viewer, Role::Operator, Role::Admin] {
            let key = Credential::ApiKey { id: Uuid::new_v4() };
            for credential in [session(AuthMethod::Password, Utc::now()), key] {
                callers.push(caller(credential, role));
            }
        }
        let mut demo = caller(Credential::Anonymous, Role::Viewer);
        demo.is_demo_readonly = true;
        callers.push(demo);
        // CIP_DEV_AUTH_DISABLED
        callers.push(caller(Credential::Anonymous, Role::Admin));

        for ctx in callers {
            let role_error = |min: Role| {
                (ctx.role < min).then(|| {
                    AuthError::Forbidden(format!(
                        "role '{}' required (current: '{}')",
                        min.as_str(),
                        ctx.role.as_str()
                    ))
                })
            };
            for (action, rule) in RULES {
                let is_api_key = matches!(ctx.credential, Credential::ApiKey { .. });
                let expected = match rule {
                    _ if is_api_key
                        && matches!(action, Action::CreateApiKey | Action::RevokeApiKey) =>
                    {
                        Some(AuthError::Forbidden(
                            "API keys cannot create or revoke API keys; sign in as an admin user"
                                .to_string(),
                        ))
                    }
                    Rule::SignedIn => None,
                    Rule::Role(min) => role_error(*min),
                    Rule::Write(_) if ctx.is_demo_readonly => Some(AuthError::DemoReadOnly),
                    Rule::Write(min) => role_error(*min),
                    Rule::User(_) if ctx.user_id.is_some() => None,
                    Rule::User(message) => Some(AuthError::Forbidden(message.to_string())),
                };
                let answer = question(ctx.clone(), *action).answer();
                assert_eq!(
                    answer.err().map(|e| format!("{e:?}")),
                    expected.map(|e| format!("{e:?}")),
                    "{action:?} {:?} {:?}",
                    ctx.role,
                    ctx.credential
                );
            }
        }
    }

    #[test]
    fn nobody_reaches_another_tenant_or_another_account() {
        for &action in Action::ALL {
            let ctx = caller(session(AuthMethod::Passkey, Utc::now()), Role::Admin);
            let mut other = question(ctx.clone(), action);
            assert!(other.answer().is_ok(), "{action:?}");
            match &mut other.resource {
                Resource::TenantData { tenant } | Resource::Account { tenant, .. } => {
                    *tenant = Uuid::new_v4();
                }
            }
            let error = other.answer().unwrap_err().to_string();
            assert!(error.contains("another tenant"), "{action:?} {error}");
        }
        let ctx = caller(session(AuthMethod::Passkey, Utc::now()), Role::Admin);
        let mut other = question(ctx.clone(), Action::DeletePasskey);
        other.resource = Resource::Account {
            tenant: ctx.tenant_id,
            owner: Some(Uuid::new_v4()),
        };
        assert!(matches!(other.answer(), Err(AuthError::Forbidden(_))));
    }

    #[test]
    fn a_recent_passkey_login_is_needed_by_those_who_have_a_passkey() {
        let now = Utc::now();
        let ask = |method, age_secs| {
            let at = now - TimeDelta::seconds(age_secs);
            let mut q = question(
                caller(session(method, at), Role::Admin),
                Action::CreateApiKey,
            );
            q.now = now;
            q.has_passkey = Some(true);
            q
        };
        for age in [-30, 0, 299, 300] {
            assert!(ask(AuthMethod::Passkey, age).answer().is_ok(), "{age}");
            assert!(ask(AuthMethod::RecoveryCode, age).answer().is_ok(), "{age}");
        }
        for (method, age) in [
            (AuthMethod::Passkey, 301),
            (AuthMethod::Passkey, -31),
            (AuthMethod::RecoveryCode, 301),
            (AuthMethod::RecoveryCode, -31),
            (AuthMethod::Password, 0),
            (AuthMethod::Oidc, 0),
        ] {
            let mut q = ask(method, age);
            assert!(matches!(q.answer(), Err(AuthError::StepUpRequired)));
            q.has_passkey = None;
            assert!(matches!(q.answer(), Err(AuthError::StepUpRequired)));
            q.has_passkey = Some(false);
            assert!(q.answer().is_ok());
            // Nobody could sign in with a passkey to satisfy the rule.
            q.has_passkey = Some(true);
            q.passkeys_enabled = false;
            assert!(q.answer().is_ok());
        }
        // Signing in again would not help a viewer.
        let mut viewer = ask(AuthMethod::Password, 0);
        viewer.ctx.role = Role::Viewer;
        let error = viewer.answer().unwrap_err().to_string();
        assert!(error.contains("role 'admin' required"), "{error}");
    }

    #[tokio::test]
    async fn a_failed_passkey_lookup_denies() {
        let ask = |method| {
            question(
                caller(session(method, Utc::now()), Role::Admin),
                Action::DeletePasskey,
            )
        };
        let failed = async { Err(StorageError::NotFound("down".to_string())) };
        let mut unknown = ask(AuthMethod::Password);
        unknown.has_passkey = None;
        assert!(matches!(
            unknown.answer_with(failed).await,
            Err(AuthError::Internal(_))
        ));
        // Not looked up where it does not matter.
        let unused = async { Err(StorageError::NotFound("asked".to_string())) };
        let recent = ask(AuthMethod::Passkey);
        assert!(recent.answer_with(unused).await.is_ok());
    }

    #[test]
    fn the_embedded_policies_are_valid() {
        check_policies().unwrap();
    }

    #[test]
    fn bad_policies_are_refused_with_a_reason() {
        let refused = |schema: &str, policy: &str| {
            let error = Policies::load(schema, &[("extra", policy)]).err();
            error.unwrap_or_else(|| panic!("accepted {policy}"))
        };
        for (policy, reason) in [
            ("permit (principal, action", "extra"),
            (
                "permit (principal, action, resource) when { principal.rank == 1 };",
                "rank",
            ),
            (
                "permit (principal, action == Action::\"fly\", resource);",
                "fly",
            ),
            ("forbid (principal, action, resource);", "@denial"),
            (
                "@denial(\"typo\") forbid (principal, action, resource);",
                "@denial",
            ),
        ] {
            let error = refused(SCHEMA, policy);
            assert!(error.contains(reason), "{policy}: {error}");
        }
        let missing = SCHEMA.replace("listPasskeys", "listKeys");
        let error = refused(&missing, "permit (principal, action, resource);");
        assert!(error.contains("not in both"), "{error}");
    }

    #[test]
    fn a_question_that_cannot_be_decided_is_denied() {
        let mut ctx = caller(session(AuthMethod::Password, Utc::now()), Role::Admin);
        ctx.user_id = None;
        let answer = question(ctx, Action::ReadProfile).answer();
        assert!(matches!(answer, Err(AuthError::Internal(_))));
    }
}
