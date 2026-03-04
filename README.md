## extractEPSSData

Small Go CLI that fetches Veracode SCA findings, extracts EPSS data, and exports it to a CSV for use in Excel.

### What it does

- **Discovers applications** via the Veracode Applications REST API (`/appsec/v1/applications`) as described in the Applications API docs ([link](https://docs.veracode.com/r/c_apps_intro)).
- **Fetches SCA findings** for each application using the Findings REST API (`/appsec/v2/applications/{guid}/findings?scan_type=SCA`), based on the Findings API spec ([link](https://docs.veracode.com/r/c_findings_v2_intro), [SwaggerHub spec](https://app.swaggerhub.com/apis/Veracode/veracode-findings_api_specification/2.1#/Application%20findings%20information./getFindingsUsingGET)).
- **Extracts** for each finding:
  - Application **profile name**
  - **Library name**
  - **Library version**
  - **EPSS score** from `_embedded.findings.findings_details.cve.exploitability` (field `epss_score`)
- **Writes** the result to a CSV file that can be imported into Excel.

### Prerequisites

- Go 1.20+ installed.
- Veracode API credentials with appropriate roles for:
  - Applications API
  - Findings API

Authentication uses Veracode HMAC as described in the docs ([link](https://docs.veracode.com/r/c_enabling_hmac)).

### Authentication & region selection

The tool supports credentials via **flags** or **environment variables**:

- **Env vars**
  - `VERACODE_API_KEY_ID`
  - `VERACODE_API_KEY_SECRET`
- **Flags**
  - `-api-id` – API key ID (overrides env if set)
  - `-api-key` – API key secret (overrides env if set)

**Base URL logic**:

- If the API ID starts with `vera01ei-` and the API key starts with `vera01es-`, the tool uses `https://api.veracode.eu` as the base URL.
- Otherwise it uses `https://api.veracode.com`.


### Building

From the project root:

```bash
go build -o extractEPSSData .
```

This produces a binary named `extractEPSSData`.

### Running

With environment variables:

```bash
export VERACODE_API_KEY_ID=vera...
export VERACODE_API_KEY_SECRET=vera...

./extractEPSSData
```

With explicit flags:

```bash
./extractEPSSData \
  -api-id vera... \
  -api-key vera... \
  -out veracode_epss.csv
```

Available flags:

- `-api-id` – API key ID (optional if env var is set)
- `-api-key` – API key secret (optional if env var is set)
- `-out` – Output CSV path (default: `veracode_epss.csv`)
- `-timeout` – HTTP timeout in seconds (default: `60`)

### Output format

The generated CSV has the following header:

- `profile_name`
- `library_name`
- `library_version`
- `cve`
- `epss_score`
- `epss_percentile`
- `cvss3_score`

Each row corresponds to a single SCA finding for a given application. `epss` is empty if no EPSS score is present in the finding.

