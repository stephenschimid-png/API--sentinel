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

## Login rate limit

- POST /identity/api/auth/login: 10 wrong-password attempts, never blocked
  or slowed (no 429/423). CONFIRMED real weakness. MEDIUM.

## Not completed

- BOLA on /identity/api/v2/user/videos/{video_id}: attempted, not finished.
  Needs Bob's real video_id found by hand. Revisit in Stage 9 or before
  customer pilot.

## Stage 4 summary

Tested: static scan, authentication bypass, BOLA (vehicle location),
authorization boundary logic, response headers, rate limiting, login
rate limiting.
Confirmed real bugs in crAPI: BOLA on vehicle location, unauthenticated
request crashing mechanic/receive_report, no login rate limit.
False positives found and fixed: public sign-in routes rated high.
Scanner improvement made because of this testing: server errors (5xx)
on a request with no credentials are now flagged as a finding, not
silently skipped.
Known scanner gaps going into Stage 5: active checks skip most POST
endpoints and any path containing {id} unless given to it by hand;
web-started jobs only run two of the five active checks.
