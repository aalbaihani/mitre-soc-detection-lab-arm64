# Failed logins in Splunk — Windows Event ID 4625

[Watch the recorded lab](https://youtu.be/HkcIvu3prxI) · [Full article](https://cyberwithali.blogspot.com/2026/11/detect-failed-logins-in-splunk-windows.html)

## Verified experiment

Five controlled local logon failures on our own Windows VM produced five Security Event ID 4625 records and one Splunk result containing `failures=5`. The test used a synthetic nonexistent identity, Logon Type 2, and a dummy password. It was not a remote attack. Device and account identifiers in the video are anonymized.

## Collection

Collect the Windows **Security** log; Sysmon-only collection does not include these events. This lab used a separate Security forwarder with its own checkpoint, invoked manually, targeting `index=windows-logs` and `sourcetype="XmlWinEventLog:Security"`. Credentials and forwarding tokens are intentionally excluded.

Read the audit setting in elevated Windows PowerShell:

```powershell
auditpol /get /subcategory:"Logon"
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 5 |
  Select-Object TimeCreated, Id | Format-Table -AutoSize
```

The second command shows recent failures, not necessarily your test. Correlate the synthetic identity and record IDs privately. Allow delivery time before checking Splunk.

## Detection search

Use a time range covering your test. The recording uses historical evidence and an absolute time range; this reusable example uses the last 15 minutes. XML extraction matches the lab format.

```spl
index=windows-logs earliest=-15m sourcetype="XmlWinEventLog:Security"
| rex "<EventID>(?<event_id>[^<]+)"
| rex "<EventRecordID>(?<record_id>[^<]+)"
| rex "<Data Name='TargetUserName'>(?<target_user>[^<]+)"
| where event_id="4625" AND like(target_user,"CWA_Test_%")
| dedup host record_id
| bin _time span=5m
| stats count AS failures BY _time host target_user
| where failures>=3
| eval device="Windows lab", account="Synthetic test identity", finding="Repeated local login failures"
| table _time device account failures finding
```

## Interpretation and limits

- Deduplication avoids counting repeated deliveries within the selected log and time range.
- Fixed five-minute buckets group failures by host and account; groups of at least three are returned.
- The `like` underscores are wildcards, so the prefix filter is lab-scoped, not a strict identity validator.
- This is a search result, not a configured automatic alert or proof of malicious activity.
- Attempts split across bucket boundaries may be missed. Production use needs tested field extraction, thresholds, context and scheduling.
- Display aliases hide identifiers in the final table; they do not sanitize raw logs or source recordings.

Try changing the threshold to six: a group of five should disappear. Compare fixed buckets with a rolling window before operational use.

## ملخص بالعربية

أنشأنا خمس محاولات تسجيل دخول فاشلة داخل جهاز افتراضي نملكه، ثم تحققنا من الحدث 4625 في سجل الأمان وبحثنا عنه في Splunk. حذفنا النسخ المكررة وجمعنا المحاولات ضمن فترات ثابتة مدتها خمس دقائق. النتيجة تضم خمس محاولات، وهي نتيجة بحث وليست تنبيهًا آليًا أو دليلًا كافيًا على هجوم.

Real lab recordings, edited for clarity and privacy; English AI narration and Arabic captions.
