# Change Log

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com), and this project adheres to [Semantic Versioning](https://semver.org).

## [4.0.0] - 26-11-2026

> [!IMPORTANT]
> Import the new GetConnector(s) in AFAS Profit and give the App Connector access before updating the task script. See the README for the required GetConnector(s).

### Added
- Added validation of the employee number: a value with a comma or semicolon is rejected, because AFAS uses these characters to separate filter values.
- Added a check on an empty `access_token` in the OAuth token response.
- Added the AFAS request header `IntegrationId`, which was missing in this task.
- Added the update of the AFAS user (`KnUser`): `EmAd` when the mail change is requested and `Upn` when the UPN change is requested, using the GetConnector `T4E_HelloID_Target_Users` of [HelloID-Conn-Prov-Target-AFAS-Profit-Users](https://github.com/Tools4everBV/HelloID-Conn-Prov-Target-AFAS-Profit-Users). The AFAS user is skipped when the employee has no user (`UsId`). Aligns this task with HelloID-Conn-SA-Full-AD-AFAS-Update-UPN-Email.

### Changed
- Changed the AFAS GetConnector to `T4E_HelloID_Target_Employees` of [HelloID-Conn-Prov-Target-AFAS-Profit-Employees](https://github.com/Tools4everBV/HelloID-Conn-Prov-Target-AFAS-Profit-Employees) (breaking: replaces `T4E_HelloID_Users_v2`). The employee is queried on `EmId` and the field ids are equal to the AFAS field codes.
- Changed the AFAS update to only send changed fields and to clear a field with an empty string when the new value is empty.
- Changed AFAS error handling: the task fails with a clear message when no employee or multiple employees are found, or when the person number (`BcCo`) or a mapped field is missing in the GetConnector.
- Changed the AFAS OAuth token to be requested once for both the employee and the user update.
- Changed the task script to the structure of HelloID-Conn-SA-Full-EntraID-AFAS-Update-UPN-Mail: a header, an init region with all global and form variables, a functions region and one region per system, with the same AFAS region in all AFAS tasks.
- Changed the datasource scripts to the same structure and Entra ID functions as the task script.
- Changed the "not changed" check of the uniqueness validation to be case-sensitive for the UPN, so a change of only the casing is allowed. For mail the check stays case-insensitive, because Exchange Online keeps the casing of the existing address.
- Changed the comparison with the current AFAS values to be case-sensitive, so a change of only the casing is sent to AFAS.

### Fixed
- The uniqueness validation wrote the found users as warnings to the log.
- The uniqueness validation did not find a proxy address that is only an alias, because Microsoft Graph was searched without the `smtp:` prefix.

## [3.0.1] - 2026-11-17

### Fixed

- Boolean values (`blnMail`, `blnUPN`) are now checked for null or empty before `[System.Convert]::ToBoolean()`, so a switch that was not touched in the form no longer causes an error

## [3.0.0] - 29-09-2026

### Changed
- Changed authentication to OAuth client credentials (breaking: `AFASToken` global variable replaced by `AFASClientId` and `AFASClientSecret`)

## [2.0.0] - 27-05-2026

### Changed

- Standardized datasource and task resource naming to the current convention for Entra ID/AFAS update-mail/upn assets.
- Refactored lookup datasource and update task scripts for the revised convention and setup flow.
- Refreshed `README.md` to match the revised configuration and behavior.


## [1.0.0] - 12-09-2024

Initial release
