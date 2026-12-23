# Evening R14 test checklist — synthetic only

Use the matching R14 Pi kit, staff Windows22, attendee/staff Android21, owner Windows13 and owner Android11. The APKs use disposable test signatures; if Android rejects an upgrade, report it. **Do not uninstall, clear data, or discard an unresolved payment/replacement/owner recovery journal.** No real identity, live payment, production operation or global CA installation.

| # | Test | Expected observation |
|---|---|---|
| 1 | On the Pi 2 extract the whole kit, run `bash run-pi2-update-test.sh`. | ARMv7 / CPython 3.13 selected, signed candidate verified, four healthy diagnostic services, injected failure rolls back, repeat/replay denied. |
| 2 | Start the private test bench with the Pi's and each client's exact private LAN IPv4, as in START-HERE. | Profiles generated; independently confirm the full terminal CA SHA-256 on each client; only explicit private client IPs can connect. |
| 3 | Android attendee: Account sign-in and profile, Tickets current catalog, review and simulate payment, Wallet receipt and verified QR. | Exact synthetic order, owning receipt/QR. In Tickets choose Verify final order and start another; first receipt remains in Wallet. No second checkout on unresolved prior order. |
| 4 | Android staff: separate native Staff/Reg proofs; Shifts → Load scoped shifts → choose Test registration desk → Review selected shift request → confirm. | Exact pending owning request reference. Windows staff Shifts → Apply for shift → Refresh eligible targets → same named shift → confirm, returns the same request reference, not a duplicate. |
| 5 | Staff Windows: Workboard and inventory → Advance task → Refresh eligible targets → select Test Windows operations preparation and Start. Android staff Workboard and notices → refresh. | Same state and revision on both. Complete from Android, then verify final revision from Windows. Expired selections require refresh. |
| 5a | Windows staff Workboard and inventory → Publish internal notice → Refresh eligible targets, Fill blank IDs, enter synthetic title/text. Review and confirm, then Android Workboard and notices → Refresh. Withdraw named notice from Windows, then refresh Android. | Exact notice appears then disappears from owning view; no real external delivery. If result uncertain keep same stable ID/text and reconcile; do not create a duplicate. |
| 6 | Admission: scan the attendee's signed QR once and repeat; desk with exact registration reference review replacement. | Confirmed then already confirmed; replacement revokes prior QR and does not add another admission. If response uncertain, preserve exact journal, reconcile rather than issue a new replacement. Printing is a separate physical test. |
| 7 | Master Windows and Android: import respective profile, refresh local synthetic owner proof, reconnect, inspect Overview and Servers. | Correct same-event synthetic order/admission/shift summary; registered synthetic worker separate from OS-visible test host architecture/resources. |
| 8 | Master Applications and Databases: read registered test target status. | Current verified app version/config/health, candidate choices, and database schema/integrity/size/backup metadata. Candidate/backup controls expire after 30s; preview, separate approve and exact execute only with fresh owner proof. The targets are disposable fixtures. |
| 9 | Each native app: Check signed update offer, then explicitly Stage TEST file, repeat. | Exact matching lane verified; first stage verified-test-staging-only, second already-verified-test-staging. No launch or installation. |

## Running the private bench
In the extracted kit on the Pi, replace placeholders with actual private IPv4 addresses, never port-forward. Choose a new output directory (the existing one is refused).
```sh
bash run-pi2-native-bench.sh --bind <PI-IP> --client <PHONE-IP> --client <WINDOWS-IP> --output "$HOME/lfc-test-session-1" --lifetime 900
```

Owner proof renewal from another Pi terminal while the fixture is running:
```sh
(umask 077; touch "$HOME/lfc-test-session-1/OWNER-SYNTHETIC-PROOFS/refresh-windows")
# For master Android instead:
(umask 077; touch "$HOME/lfc-test-session-1/OWNER-SYNTHETIC-PROOFS/refresh-android")
```
Wait for marker removal, read the corresponding separate test proof file, and reconnect immediately. Approval requires fresh authentication within 60 seconds. The test fixture expires after at most 15 minutes; start a new session rather than bypassing limits.

**Report back:** give test number, app/OS, expected vs observed, exact non-secret error or screenshot, and Pi terminal output for test 1/2. Keep proof files and full private journals out of chat. Any real OS/ARM/LAN/printing failure is a separate test blocker; no production rollout yet.
