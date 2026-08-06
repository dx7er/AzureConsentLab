# Sentinel Hunting Queries

Ad-hoc Microsoft Sentinel hunting queries for the OAuth Illicit Consent Grant attack (MITRE ATT&CK [T1528](https://attack.mitre.org/techniques/T1528/)).

Hunting queries do not auto-alert. Run them from the Sentinel Hunting blade during triage, on a schedule you control, or ad hoc when responding to a suspected consent-abuse incident. To deploy, paste each KQL into a new saved query on the Log Analytics workspace or into the Sentinel Hunting blade.

## Lab context

Built and validated against Altered Security's CARTP training tenant during Learning Objective 9 (Illicit Consent Grant). The CARTP environment cannot be replicated on a personal or student Azure subscription; the queries target the standard `AuditLogs`, `SigninLogs`, `AADServicePrincipalSignInLogs`, and `MicrosoftGraphActivityLogs` tables that any Entra ID tenant produces once diagnostic settings are enabled.

## Query catalogue

| # | Hunt | Data source | Purpose |
|---|---|---|---|
| 1 | Recent Consent Grants by App | AuditLogs | 30-day roll-up of consent events grouped by app; spot suspicious names and viral spread |
| 2 | OAuth Apps Granted offline_access | AuditLogs | Every app holding a refresh token per user in the last 90 days |
| 3 | Consent Grants From Rare User Locations | AuditLogs + SigninLogs | Consent events from countries the user has never signed in from before |
| 4 | Service Principal Activity After User Session Ended | SigninLogs + MicrosoftGraphActivityLogs | SP still calling Graph 4+ hours after the delegating user's last interactive sign-in |

All four hunts map to T1528. Hunt 2 also maps to Credential Access. Hunts 3 and 4 add Persistence context.

---

## Hunt 1. Recent Consent Grants by App

**Data source:** `AuditLogs`. **Window:** last 30 days.

Enumerates every successful "Consent to application" event across the last 30 days, grouped by target application. For each app it surfaces distinct consenting users, distinct source IPs, requested scopes, and first/last seen timestamps. This is the primary hunt for T1528 because the analyst can spot apps that suddenly appear across many users, apps with suspicious names (typosquats of legitimate products), and apps that request scope combinations no legitimate integration would need.

Sort output by `DistinctUsers` DESC then `LastSeen` DESC to prioritise apps that spread quickly.

```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName == "Consent to application"
| where Result == "success"
| extend InitiatingUser = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatingIp   = tostring(InitiatedBy.user.ipAddress)
| extend TargetAppDisplayName = tostring(TargetResources[0].displayName)
| extend TargetAppId          = tostring(TargetResources[0].id)
| mv-expand ModProp = TargetResources[0].modifiedProperties
| extend PropName = tostring(ModProp.displayName)
| extend PropNewValue = tostring(parse_json(tostring(ModProp.newValue)))
| where PropName == "ConsentAction.Permissions"
| extend Scopes = extract_all(@"Scope:\s*([A-Za-z0-9_.]+)", PropNewValue)
| mv-expand Scope = Scopes to typeof(string)
| summarize
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
    DistinctUsers = dcount(InitiatingUser),
    DistinctIps   = dcount(InitiatingIp),
    Users = make_set(InitiatingUser, 100),
    SourceIps = make_set(InitiatingIp, 100),
    RequestedScopes = make_set(Scope, 100),
    ConsentCount = count()
    by TargetAppDisplayName, TargetAppId
| order by DistinctUsers desc, LastSeen desc
```

---

## Hunt 2. OAuth Apps Granted offline_access

**Data source:** `AuditLogs`. **Window:** last 90 days.

Enumerates every application that has been granted the `offline_access` scope by any user in the last 90 days. `offline_access` authorises issuance of a refresh token, valid for 90 days by default. In T1528 the attacker specifically requests `offline_access` so that revoking the user password or clearing browser cookies does not evict them: the refresh token keeps producing new access tokens for up to 90 days.

Sorted by grant count to help identify apps that have quietly accumulated refresh tokens across the user population.

```kql
AuditLogs
| where TimeGenerated > ago(90d)
| where OperationName in ("Consent to application", "Add delegated permission grant")
| where Result == "success"
| extend InitiatingUser = tostring(InitiatedBy.user.userPrincipalName)
| extend TargetAppDisplayName = tostring(TargetResources[0].displayName)
| extend TargetAppId          = tostring(TargetResources[0].id)
| mv-expand ModProp = TargetResources[0].modifiedProperties
| extend PropName = tostring(ModProp.displayName)
| extend PropNewValue = tostring(parse_json(tostring(ModProp.newValue)))
| where (PropName == "ConsentAction.Permissions" or PropName == "DelegatedPermissionGrant.Scope")
| where PropNewValue contains "offline_access"
| summarize
    FirstGrant = min(TimeGenerated), LastGrant = max(TimeGenerated),
    GrantCount = count(),
    Users = make_set(InitiatingUser, 100),
    DistinctUsers = dcount(InitiatingUser)
    by TargetAppDisplayName, TargetAppId
| order by GrantCount desc
```

---

## Hunt 3. Consent Grants From Rare User Locations

**Data source:** `AuditLogs` + `SigninLogs`. **Baseline window:** 90 days of prior sign-ins per user. **Detection window:** consent events in the last 14 days.

Correlates consent events with SigninLogs to surface consents that occurred from a country the consenting user has never signed in from before. Real T1528 campaigns frequently originate from residential-proxy exit nodes in a country the target user has no business travel to. Because the phishing link routes the victim through the real `login.microsoftonline.com` from the victim's own browser, the consent event itself looks normal until compared against historical sign-in geography.

```kql
let BaselinePeriod  = 90d;
let DetectionPeriod = 14d;
let UserCountryBaseline = SigninLogs
  | where TimeGenerated between (ago(BaselinePeriod) .. ago(DetectionPeriod))
  | where ResultType == 0
  | summarize KnownCountries = make_set(LocationDetails.countryOrRegion, 20) by UserPrincipalName;
let RecentConsentEvents = AuditLogs
  | where TimeGenerated > ago(DetectionPeriod)
  | where OperationName == "Consent to application"
  | where Result == "success"
  | extend UserPrincipalName = tolower(tostring(InitiatedBy.user.userPrincipalName))
  | extend InitiatingIp = tostring(InitiatedBy.user.ipAddress)
  | extend TargetAppDisplayName = tostring(TargetResources[0].displayName)
  | extend TargetAppId          = tostring(TargetResources[0].id)
  | project TimeGenerated, UserPrincipalName, InitiatingIp, TargetAppDisplayName, TargetAppId, CorrelationId;
let ConsentSigninContext = RecentConsentEvents
  | join kind=inner (
      SigninLogs
      | where TimeGenerated > ago(DetectionPeriod)
      | extend UserPrincipalName = tolower(UserPrincipalName)
      | extend SigninCountry = tostring(LocationDetails.countryOrRegion)
      | project SigninTime = TimeGenerated, UserPrincipalName, SigninCountry, CorrelationId
    ) on UserPrincipalName, CorrelationId;
ConsentSigninContext
| join kind=leftouter (UserCountryBaseline | extend UserPrincipalName = tolower(UserPrincipalName)) on UserPrincipalName
| extend KnownCountries = coalesce(KnownCountries, dynamic([]))
| where SigninCountry !in (KnownCountries)
| project TimeGenerated, UserPrincipalName, SigninCountry, KnownCountries, InitiatingIp,
          TargetAppDisplayName, TargetAppId, CorrelationId
```

---

## Hunt 4. Service Principal Activity After User Session Ended

**Data source:** `SigninLogs` + `MicrosoftGraphActivityLogs`. **Window:** last 14 days. **Threshold:** 4 hours after the delegating user's last interactive sign-in.

Surfaces cases where a Service Principal continues to call Microsoft Graph on a delegating user's behalf long after the user's interactive session has ended. In T1528 the attacker keeps operating on the user's behalf for up to 90 days without further user interaction, producing Graph activity in windows where the user is not signed in (outside business hours, weekends, PTO). The hunt joins per-request Graph telemetry (which carries both `ServicePrincipalId` and the delegating `UserId`) against interactive sign-ins.

**Requires** `MicrosoftGraphActivityLogs` enabled on the tenant diagnostic settings. Without it the hunt returns no rows regardless of what is happening.

```kql
let LookbackPeriod           = 14d;
let InactivityThresholdHours = 4;
let UserLastInteractive = SigninLogs
  | where TimeGenerated > ago(LookbackPeriod)
  | where ResultType == 0
  | summarize LastInteractive = max(TimeGenerated), UserPrincipalName = any(UserPrincipalName) by UserId;
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(LookbackPeriod)
| where isnotempty(UserId) and isnotempty(ServicePrincipalId)
| where not(AppId startswith_cs "00000002-" or AppId startswith_cs "00000003-"
         or AppId startswith_cs "00000004-" or AppId startswith_cs "00000005-"
         or AppId startswith_cs "00000006-" or AppId startswith_cs "00000007-")
| join kind=leftouter UserLastInteractive on UserId
| extend HoursSinceUserActive = datetime_diff('hour', TimeGenerated, LastInteractive)
| where HoursSinceUserActive > InactivityThresholdHours or isnull(LastInteractive)
| summarize
    GraphCallCount = count(),
    FirstCall = min(TimeGenerated), LastCall = max(TimeGenerated),
    DistinctEndpoints = dcount(RequestUri),
    SampleUris = make_set(RequestUri, 20),
    SourceIps  = make_set(IPAddress, 20),
    MaxHoursSinceUserActive = max(HoursSinceUserActive)
    by AppId, ServicePrincipalId, UserId, UserPrincipalName, LastInteractive
| order by GraphCallCount desc
```

---

## References

- [MITRE ATT&CK T1528](https://attack.mitre.org/techniques/T1528/)
- [Microsoft: Hunt for threats in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/hunting)
- [Microsoft Graph Activity Logs overview](https://learn.microsoft.com/entra/identity/monitoring-health/concept-microsoft-graph-activity-logs)
