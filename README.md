# ScopeForge

**Ethical OSINT & Reconnaissance Toolkit**

ScopeForge is an open-source, modular toolkit for ethical research, network intelligence, domain analysis, and authorized security investigations.

> **Project status:** Early development. Only features documented as implemented and tested should be considered available.

## Principles

- Use public, consent-based data sources.
- Test only systems and assets you own or are explicitly authorized to assess.
- Validate and normalize inputs before making external requests.
- Keep API keys and secrets out of source control.
- Clearly document data sources, limitations, and errors.

## Current feature

- **Public IP lookup (basic):** Looks up a public IPv4 or IPv6 address using the ipwho.is public API. Private, reserved, and otherwise non-global addresses are rejected.

## Planned structure

```text
scopeforge/
├── app/
│   ├── main.py
│   └── modules/
│       └── ip_intelligence.py
├── docs/
│   └── roadmap.md
├── tests/
│   └── test_ip_intelligence.py
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Run locally

Python 3.11 or newer is recommended.

1. Create and activate a virtual environment:

   ```bash
   python -m venv .venv
   ```

   Windows:

   ```powershell
   .venv\Scripts\Activate.ps1
   ```

   macOS/Linux:

   ```bash
   source .venv/bin/activate
   ```

2. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

3. Start the API:

   ```bash
   uvicorn app.main:app --reload
   ```

4. Open the interactive API docs at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

### Example

Call `GET /api/v1/ip/8.8.8.8` to look up a public IP address.

## Run tests

```bash
pytest
```

## Data source and privacy

The IP lookup feature sends the submitted public IP address to [ipwho.is](https://ipwho.is/) to retrieve its response. Do not submit private or sensitive information. Review the provider's terms and privacy policy before use.

## Roadmap

See [docs/roadmap.md](docs/roadmap.md).

## Responsible use

ScopeForge is intended for lawful, ethical research and authorized security work. Do not use it to stalk, dox, harass, bypass access controls, or investigate people without a legitimate lawful basis. Users are responsible for complying with applicable laws and third-party service terms.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
