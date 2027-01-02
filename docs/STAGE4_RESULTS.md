# Stage 4: crAPI results

- BOLA, GET /identity/api/v2/vehicle/{vehicleId}/location: DETECTED
  (account A read account B's vehicle location; endpoint chosen by hand)
- Static scan: 44 endpoints, 10 findings, 0 skipped
- False alarms: 8 signup, login and password-reset routes rated high
- Login check: 9 passed, 35 not tested
- Still to check by hand: mechanic/receive_report, shop/return_qr_code
- mechanic/receive_report, no Authorization header, valid VIN and mechanic_code:
  500 Internal Server Error (NullPointerException in UserServiceImpl,
  fail to load user by email). Missing auth check causes a crash rather than
  a clean 401. Also appears to trigger an email notification. MEDIUM.
- shop/return_qr_code: public QR linking to a generic short URL, not tied to
  any user. No issue found.
