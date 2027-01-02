# Stage 4: crAPI results

- BOLA, GET /identity/api/v2/vehicle/{vehicleId}/location: DETECTED
  (account A read account B's vehicle location; endpoint chosen by hand)
- Static scan: 44 endpoints, 10 findings, 0 skipped
- False alarms: 8 signup, login and password-reset routes rated high
- Login check: 9 passed, 35 not tested
- Still to check by hand: mechanic/receive_report, shop/return_qr_code
