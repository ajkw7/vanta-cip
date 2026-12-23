// Who may do what. Anything not permitted here is denied.

permit (
  principal in Role::"viewer",
  action in Action::"read",
  resource
);

permit (
  principal in Role::"operator",
  action in Action::"operate",
  resource
);

permit (
  principal in Role::"admin",
  action in Action::"administer",
  resource
);

// Users manage how they sign in themselves, whatever their role. API keys and
// anonymous callers have no account.
permit (
  principal is User,
  action in Action::"ownAccount",
  resource
)
when { resource has owner && resource.owner == principal };
