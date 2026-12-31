# Schwab Web

A read-only dashboard for Schwab accounts, built on [Schwabdev](https://github.com/tylerebowers/Schwabdev). Every page and API requires an Auth0 login from an address in `ALLOWED_EMAILS`. It has no trading endpoints.

## Setup

1. `py -3.14 -m venv .venv`, then `.venv\Scripts\python -m pip install -r requirements.txt`
2. Copy `.env.example` to `.env` and fill it in.
3. Register `https://ab0h.com/callback` in Auth0 and `https://ab0h.com/schwab/callback` in the Schwab developer app.
4. Run `.venv\Scripts\python app.py`. It listens on `127.0.0.1:5000`, so put an HTTPS proxy or tunnel for the public address in front of it.
5. Log in and choose **Connect Schwab**. Schwab requires this again every 7 days.

Run one process only: login sessions are kept in memory, so a restart signs you out.

## API

- `GET /api/accounts`: balances and positions
- `GET /api/orders`: orders from the last 30 days
- `GET /api/quotes?symbols=AAPL,MSFT`

## Tests

`.venv\Scripts\python -m pip install pytest`, then `.venv\Scripts\python -m pytest`
