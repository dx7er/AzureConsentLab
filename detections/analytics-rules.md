# Sentinel Analytics Rules

Microsoft Sentinel scheduled analytics rules for the OAuth Illicit Consent Grant attack (MITRE ATT&CK [T1528](https://attack.mitre.org/techniques/T1528/)).

Five rules covering the full attack chain from consent event to post-consent Graph abuse. Each rule is presented with its KQL, data source, severity, MITRE mapping, and tuning notes. To deploy in Sentinel, copy the KQL into a new **Scheduled query rule** in the Sentinel Analytics blade and set the frequency, period, and entity mappings noted on each rule.

## Lab context

The rules were built against Altered Security's CARTP training tenant during Learning Objective 9 (Illicit Consent Grant). That tenant is provided by Altered Security and cannot be replicated on a personal or student Azure subscription. The rules are therefore reference implementations, tested against the CARTP logs, and written to schemas that match the tables any real Entra ID tenant produces once the diagnostic settings below are enabled.

## Prerequisites

| Table | Used by | How to onboard |
|---|---|---|
| `AuditLogs` | Rules 1, 2, 3 | Entra admin center > Monitoring & health > Diagnostic settings > send `AuditLogs` to Log Analytics |
| `AADServicePrincipalSignInLogs` | Rule 4 | Same diagnostic setting; enable `ServicePrincipalSignInLogs` |
| `MicrosoftGraphActivityLogs` | Rule 5 | Preview feature. See [Microsoft Learn](https://learn.microsoft.com/entra/identity/monitoring-health/concept-microsoft-graph-activity-logs). If the table is not onboarded, disable Rule 5. |

Microsoft first-party apps (client IDs starting `00000002-` through `00000007-`) are excluded in every rule to control noise.

## Rule catalogue

| # | Rule | Severity | Data source | Fires on |
|---|---|---|---|---|
| 1 | High-Risk Delegated Scopes | High | AuditLogs | User consents to app requesting Mail.\*, Files.\*.All, Contacts.\*, offline_access |
| 2 | Unverified Publisher | Medium | AuditLogs | Consent granted to a multi-tenant app whose publisher is not verified by Microsoft |
| 3 | Admin Consent to Multi-Tenant App | High | AuditLogs | Admin grants tenant-wide consent to a non-Microsoft multi-tenant app |
| 4 | Service Principal First Sign-In | Medium | AADServicePrincipalSignInLogs | SP signs in for the first time (14-day baseline) |
| 5 | OAuth App Mass Mailbox Access | High | MicrosoftGraphActivityLogs | Non-first-party SP calls Graph `/messages` endpoints more than 100 times in 1 hour |

MITRE mapping: rules 1-4 map to T1528. Rule 3 also maps to T1098.003. Rule 5 also maps to T1114.002.

---

## Rule 1. High-Risk Delegated Scopes

**Severity:** High. **Frequency:** every 1 hour. **Period:** 1 hour. **Data source:** `AuditLogs`.

Fires when a user consents to an OAuth application that requested delegated Microsoft Graph scopes commonly abused in T1528, including `Mail.Read`, `Mail.ReadWrite`, `Files.Read.All`, `Files.ReadWrite.All`, `Contacts.Read`, and `offline_access`. `offline_access` is called out because it issues a 90-day refresh token, turning a single consent event into long-lived persistence. This is the class of scope pattern used in the Midnight Blizzard January 2024 intrusion.

**Tuning.** Add trusted vendor application IDs to `AllowlistedAppIds` to suppress known-good SaaS integrations (Slack, DocuSign) that legitimately request Mail or Files scopes.

```kql
let HighRiskScopes = dynamic([
  "Mail.Read", "Mail.ReadWrite", "Mail.Send",
  "Files.Read.All", "Files.ReadWrite.All",
  "Contacts.Read", "Contacts.ReadWrite",
  "Notes.Read.All", "Notes.ReadWrite.All",
  "Sites.Read.All", "Sites.ReadWrite.All",
  "Chat.Read", "Chat.ReadWrite",
  "ChannelMessage.Read.All",
  "Directory.Read.All", "Directory.ReadWrite.All",
  "User.ReadBasic.All", "User.Read.All",
  "offline_access"
]);
let AllowlistedAppIds = dynamic([]);
AuditLogs
| where OperationName == "Consent to application"
| where Result == "success"
| extend InitiatingUser = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatingIp   = tostring(InitiatedBy.user.ipAddress)
| extend TargetAppDisplayName = tostring(TargetResources[0].displayName)
| extend TargetAppId          = tostring(TargetResources[0].id)
| mv-expand ModProp = TargetResources[0].modifiedProperties
| extend PropName = tostring(ModProp.displayName)
| where PropName == "ConsentAction.Permissions"
| extend RawPerms   = tostring(parse_json(tostring(ModProp.newValue)))
| extend ScopeMatch = extract_all(@"Scope:\s*([A-Za-z0-9_.]+)", RawPerms)
| mv-expand Scope = ScopeMatch to typeof(string)
| where Scope in (HighRiskScopes)
| where TargetAppId !in (AllowlistedAppIds)
| where not(TargetAppId startswith_cs "00000002-" or TargetAppId startswith_cs "00000003-"
         or TargetAppId startswith_cs "00000004-" or TargetAppId startswith_cs "00000005-"
         or TargetAppId startswith_cs "00000006-" or TargetAppId startswith_cs "00000007-")
| summarize StartTime = min(TimeGenerated), EndTime = max(TimeGenerated),
            GrantedScopes = make_set(Scope),
            CorrelationIds = make_set(CorrelationId)
    by InitiatingUser, InitiatingIp, TargetAppDisplayName, TargetAppId
```

**Entity mappings.** `Account` -> InitiatingUser, `IP` -> InitiatingIp, `CloudApplication` -> TargetAppId + TargetAppDisplayName.

**Tactics:** Initial Access, Persistence. **Techniques:** T1528.

---

## Rule 2. Unverified Publisher

**Severity:** Medium. **Frequency:** every 1 hour. **Period:** 1 hour. **Data source:** `AuditLogs`.

Fires when a user consents to a multi-tenant OAuth application whose publisher is not verified by Microsoft (`verifiedPublisher.displayName` is empty, null, or literal "None"). Publisher verification is one of the strongest low-friction signals against T1528 because an attacker registering a throwaway multi-tenant app in a burner tenant will not have completed publisher verification.

**Tuning.** Line-of-business apps developed in-house also have no verified publisher; add their app IDs to `InternalAppIds`. In tenants with "Do not allow user consent" enforced, raise severity to High because any hit is a policy bypass.

```kql
let InternalAppIds = dynamic([]);
AuditLogs
| where OperationName == "Consent to application"
| where Result == "success"
| extend InitiatingUser = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatingIp   = tostring(InitiatedBy.user.ipAddress)
| extend TargetAppDisplayName = tostring(TargetResources[0].displayName)
| extend TargetAppId          = tostring(TargetResources[0].id)
| mv-expand ModProp = TargetResources[0].modifiedProperties
| extend PropName = tostring(ModProp.displayName)
| extend PropNewValue = tostring(parse_json(tostring(ModProp.newValue)))
| summarize
    ScopesRaw    = make_list_if(PropNewValue, PropName == "ConsentAction.Permissions"),
    PublisherRaw = make_list_if(PropNewValue, PropName == "VerifiedPublisher.DisplayName" or PropName == "VerifiedPublisherDisplayName")
    by TimeGenerated, InitiatingUser, InitiatingIp, TargetAppDisplayName, TargetAppId, CorrelationId
| extend PublisherClean = tostring(PublisherRaw[0])
| where isempty(PublisherClean) or PublisherClean == "" or PublisherClean =~ "None" or PublisherClean =~ "null"
| where TargetAppId !in (InternalAppIds)
```

**Entity mappings.** `Account` -> InitiatingUser, `IP` -> InitiatingIp, `CloudApplication` -> TargetAppId + TargetAppDisplayName.

**Tactics:** Initial Access. **Techniques:** T1528.

---

## Rule 3. Admin Consent to Multi-Tenant App

**Severity:** High. **Frequency:** every 15 minutes. **Period:** 15 minutes. **Data source:** `AuditLogs`.

Fires when an administrator grants tenant-wide admin consent to a multi-tenant OAuth application that is not a Microsoft first-party app. Admin consent bypasses per-user consent prompts and grants the requested scopes for every user in the tenant, so a single click can hand an attacker access to every mailbox and OneDrive in the organisation. This is the highest-impact variant of T1528.

**Tuning.** Some legitimate SaaS onboarding will trigger this (new Slack or Zoom rollout). Confirm the app ID matches the expected vendor before treating as malicious. Correlate on `CorrelationId` with Rule 1: both firing together is near-certain compromise.

```kql
let AllowlistedAppIds = dynamic([]);
AuditLogs
| where OperationName in ("Consent to application", "Add delegated permission grant", "Add app role assignment to service principal")
| where Result == "success"
| extend InitiatingUser = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatingIp   = tostring(InitiatedBy.user.ipAddress)
| extend TargetAppDisplayName = tostring(TargetResources[0].displayName)
| extend TargetAppId          = tostring(TargetResources[0].id)
| mv-expand ModProp = TargetResources[0].modifiedProperties
| extend PropName = tostring(ModProp.displayName)
| extend PropNewValue = tostring(parse_json(tostring(ModProp.newValue)))
| summarize
    IsAdminConsent = make_list_if(PropNewValue, PropName == "ConsentContext.IsAdminConsent"),
    Scopes         = make_list_if(PropNewValue, PropName == "ConsentAction.Permissions" or PropName == "DelegatedPermissionGrant.Scope" or PropName == "AppRole.Value"),
    Publisher      = make_list_if(PropNewValue, PropName has "VerifiedPublisher")
    by TimeGenerated, OperationName, InitiatingUser, InitiatingIp, TargetAppDisplayName, TargetAppId, CorrelationId
| extend IsAdminConsentClean = tostring(IsAdminConsent[0])
| where IsAdminConsentClean =~ "True"
| where TargetAppId !in (AllowlistedAppIds)
| where not(TargetAppId startswith_cs "00000002-" or TargetAppId startswith_cs "00000003-"
         or TargetAppId startswith_cs "00000004-" or TargetAppId startswith_cs "00000005-"
         or TargetAppId startswith_cs "00000006-" or TargetAppId startswith_cs "00000007-")
```

**Entity mappings.** `Account` -> InitiatingUser, `IP` -> InitiatingIp, `CloudApplication` -> TargetAppId + TargetAppDisplayName.

**Tactics:** Persistence, Privilege Escalation. **Techniques:** T1528, T1098.003.

---

## Rule 4. Service Principal First Sign-In

**Severity:** Medium. **Frequency:** every 1 hour. **Period:** 14 days (baseline). **Data source:** `AADServicePrincipalSignInLogs`.

Fires on the first observed sign-in of a Service Principal in the tenant. In T1528 the attacker exchanges the victim consent code for tokens and immediately begins calling Graph as the victim, producing an SP sign-in that has never been seen before. The rule compares the last 1 hour against a 14-day baseline.

**Tuning.** In new tenants (< 30 days old) many benign SPs fire on first sign-in; extend the baseline to 60 days after 2 months of clean operation. Correlate on AppId with Rule 1: paired firings are near-certain compromise.

```kql
let BaselinePeriod   = 14d;
let DetectionWindow  = 1h;
let ExpectedNewSPs   = dynamic([]);
let Baseline = AADServicePrincipalSignInLogs
  | where TimeGenerated between (ago(BaselinePeriod) .. ago(DetectionWindow))
  | summarize by ServicePrincipalId;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(DetectionWindow)
| where ResultType == 0
| where not(AppId startswith_cs "00000002-" or AppId startswith_cs "00000003-"
         or AppId startswith_cs "00000004-" or AppId startswith_cs "00000005-"
         or AppId startswith_cs "00000006-" or AppId startswith_cs "00000007-")
| where ServicePrincipalId !in (ExpectedNewSPs)
| join kind=leftanti Baseline on ServicePrincipalId
| summarize
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
    SignInCount = count(),
    SourceIps = make_set(IPAddress, 20),
    Resources = make_set(ResourceDisplayName, 20)
    by ServicePrincipalId, ServicePrincipalName, AppId
```

**Entity mappings.** `CloudApplication` -> AppId + ServicePrincipalName, `Account` -> ServicePrincipalId.

**Tactics:** Persistence, Defense Evasion. **Techniques:** T1528.

---

## Rule 5. OAuth App Mass Mailbox Access

**Severity:** High. **Frequency:** every 1 hour. **Period:** 1 hour. **Data source:** `MicrosoftGraphActivityLogs`.

Fires when a non-first-party Service Principal calls the Microsoft Graph mail endpoints more than 100 times in one hour. This is the post-consent action stage: the attacker has an access token in the victim's name and is enumerating or exfiltrating mailbox contents through `/me/messages`, `/users/{id}/messages`, or `/me/mailFolders`. Maps to T1528 leading to T1114.002 (Remote Email Collection).

**Tuning.** Legitimate third-party mail integrations (backup, archiving) may trip this. Add their AppIds to `KnownMailIntegrationAppIds` after review. Genuine Outlook mail-sync clients authenticate as first-party SPs and are already excluded.

```kql
let RequestThreshold = 100;
let KnownMailIntegrationAppIds = dynamic([]);
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1h)
| where RequestUri matches regex @"(?i)/(v1\.0|beta)/(me|users/[^/]+)/(messages|mailFolders|mail)"
| where ResponseStatusCode between (200 .. 299)
| where not(AppId startswith_cs "00000002-" or AppId startswith_cs "00000003-"
         or AppId startswith_cs "00000004-" or AppId startswith_cs "00000005-"
         or AppId startswith_cs "00000006-" or AppId startswith_cs "00000007-")
| where AppId !in (KnownMailIntegrationAppIds)
| summarize
    RequestCount = count(),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
    DistinctTargets = dcount(RequestUri),
    SampleUris = make_set(RequestUri, 20),
    SourceIps  = make_set(IPAddress, 20)
    by AppId, ServicePrincipalId, UserId
| where RequestCount > RequestThreshold
```

**Entity mappings.** `CloudApplication` -> AppId, `Account` -> UserId, `Account` -> ServicePrincipalId.

**Tactics:** Collection, Exfiltration. **Techniques:** T1528, T1114.002.

---

## References

- [MITRE ATT&CK T1528](https://attack.mitre.org/techniques/T1528/)
- [Microsoft: Investigate risky OAuth apps](https://learn.microsoft.com/defender-cloud-apps/investigate-risky-oauth)
- [Microsoft Entra security operations guide for applications](https://learn.microsoft.com/entra/architecture/security-operations-applications)
- [Midnight Blizzard responder guidance](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/)
