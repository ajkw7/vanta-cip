// Limits that no role lifts. `@denial` tells the server which error to answer.

@denial("another_tenant")
forbid (principal, action, resource)
unless { principal.tenant == resource.tenant };

@denial("demo_read_only")
forbid (
  principal,
  action in Action::"write",
  resource
)
when { principal.readOnly };

@denial("api_key_cannot_manage_api_keys")
forbid (
  principal is ApiKey,
  action in [Action::"createApiKey", Action::"revokeApiKey"],
  resource
);
