// A stolen session must not be enough to mint an API key or to change how its
// user signs in. Users who have a passkey must have signed in with it (or with
// a one-time recovery code) during the last 5 minutes. This includes changes to
// passkeys: otherwise a thief would delete the passkey first.
//
// If nobody looked whether the user has a passkey, the rule applies. It does not
// apply where the server has passkeys turned off, since nobody could satisfy it.
//
// The login time comes from the database, whose clock may be a little ahead.

@denial("step_up_required")
forbid (
  principal is User,
  action in Action::"stepUp",
  resource
)
when
{
  context.passkeysEnabled &&
  !(context has hasPasskey && !context.hasPasskey)
}
unless
{
  (principal.session.method == "passkey" || principal.session.method == "recovery_code") &&
  principal.session.authenticatedAt <= context.now + 30 &&
  context.now - principal.session.authenticatedAt <= 300
};
