package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultOutputFile = "veracode_epss.csv"
	envAPIID          = "VERACODE_API_KEY_ID"
	envAPIKey         = "VERACODE_API_KEY_SECRET"
)

type credentials struct {
	ID  string
	Key string
}

var debug bool

// HMAC-related constants and helpers are adapted from the existing
// Veracode CLI workspace HMAC implementation to ensure compatibility.

// Included in the signature to inform Veracode of the signature version.
const veracodeRequestVersionString = "vcode_request_version_1"

// Expected format for the unencrypted data string.
const veracodeDataFormat = "id=%s&host=%s&url=%s&method=%s"

// Expected format for the Authorization header.
const veracodeHeaderFormat = "%s id=%s,ts=%s,nonce=%X,sig=%X"

// Prefix for the Authorization header scheme.
const veracodeHMACSHA256 = "VERACODE-HMAC-SHA-256"

const veracodeNonceSize = 16

// Minimal shape of Applications API response for listing applications.
type applicationsResponse struct {
	Embedded struct {
		Applications []struct {
			ID      string `json:"guid"`
			Profile struct {
				Name string `json:"name"`
			} `json:"profile"`
		} `json:"applications"`
	} `json:"_embedded"`
	Page struct {
		TotalPages int `json:"total_pages"`
		Number     int `json:"number"`
		Size       int `json:"size"`
	} `json:"page"`
}

// Minimal shape of Findings API response for SCA findings.
type findingsResponse struct {
	Embedded struct {
		Findings []struct {
			Details struct {
				ComponentFilename string `json:"component_filename"`
				Version           string `json:"version"`
				CVE               struct {
					Name  string `json:"name"`
					CVSS3 *struct {
						Score *float64 `json:"score"`
					} `json:"cvss3"`
					Exploitability *struct {
						EPSSScore      *float64 `json:"epss_score"`
						EPSSPercentile *float64 `json:"epss_percentile"`
					} `json:"exploitability"`
				} `json:"cve"`
			} `json:"finding_details"`
		} `json:"findings"`
	} `json:"_embedded"`
	Page struct {
		TotalPages int `json:"total_pages"`
		Number     int `json:"number"`
		Size       int `json:"size"`
	} `json:"page"`
}

type outputRow struct {
	ProfileName    string
	LibraryName    string
	LibraryVer     string
	CVE            string
	EPSSScore      string
	EPSSPercentile string
	CVSS3BaseScore string
}

func main() {
	var (
		apiIDFlag  = flag.String("api-id", "", "Veracode API ID (or use "+envAPIID+")")
		apiKeyFlag = flag.String("api-key", "", "Veracode API key (or use "+envAPIKey+")")
		outFile    = flag.String("out", defaultOutputFile, "Output CSV file path")
		timeoutSec = flag.Int("timeout", 60, "HTTP client timeout in seconds")
		debugFlag  = flag.Bool("debug", false, "Enable debug logging")
	)
	flag.Parse()

	debug = *debugFlag

	creds, err := resolveCredentials(*apiIDFlag, *apiKeyFlag)
	if err != nil {
		log.Fatalf("credentials error: %v", err)
	}

	baseURL := chooseBaseURL(creds.ID, creds.Key)
	httpClient := &http.Client{
		Timeout: time.Duration(*timeoutSec) * time.Second,
	}

	ctx := context.Background()

	apps, err := fetchAllApplications(ctx, httpClient, baseURL, creds)
	if err != nil {
		log.Fatalf("fetching applications failed: %v", err)
	}
	log.Printf("Found %d application profiles", len(apps))

	// Open CSV for streaming writes to avoid holding all data in memory.
	f, err := os.Create(*outFile)
	if err != nil {
		log.Fatalf("creating output file failed: %v", err)
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	if err := w.Write([]string{
		"profile_name",
		"library_name",
		"library_version",
		"cve",
		"epss_score",
		"epss_percentile",
		"cvss3_score",
	}); err != nil {
		log.Fatalf("writing CSV header failed: %v", err)
	}

	var rowsWritten int
	for _, a := range apps {
		findings, err := fetchAllSCAFindings(ctx, httpClient, baseURL, creds, a.ID)
		if err != nil {
			log.Printf("warning: fetching findings for app %s (%s) failed: %v", a.Name, a.ID, err)
			continue
		}
		if debug {
			log.Printf("App %s (%s): fetched %d findings", a.Name, a.ID, len(findings))
		}
		for _, f := range findings {
			row := outputRow{
				ProfileName: a.Name,
				LibraryName: f.Details.ComponentFilename,
				LibraryVer:  f.Details.Version,
				CVE:         f.Details.CVE.Name,
			}
			if f.Details.CVE.Exploitability != nil {
				if f.Details.CVE.Exploitability.EPSSScore != nil {
					row.EPSSScore = fmt.Sprintf("%.6f", *f.Details.CVE.Exploitability.EPSSScore)
				}
				if f.Details.CVE.Exploitability.EPSSPercentile != nil {
					row.EPSSPercentile = fmt.Sprintf("%.6f", *f.Details.CVE.Exploitability.EPSSPercentile)
				}
			}
			if f.Details.CVE.CVSS3 != nil && f.Details.CVE.CVSS3.Score != nil {
				row.CVSS3BaseScore = fmt.Sprintf("%.1f", *f.Details.CVE.CVSS3.Score)
			}

			if err := w.Write([]string{
				row.ProfileName,
				row.LibraryName,
				row.LibraryVer,
				row.CVE,
				row.EPSSScore,
				row.EPSSPercentile,
				row.CVSS3BaseScore,
			}); err != nil {
				log.Fatalf("writing CSV row failed: %v", err)
			}
			// Flush after each row so data is persisted even if the process is interrupted.
			w.Flush()
			if err := w.Error(); err != nil {
				log.Fatalf("flushing CSV writer failed: %v", err)
			}
			rowsWritten++
		}
	}

	abs, _ := filepath.Abs(*outFile)
	log.Printf("Wrote %d rows to %s", rowsWritten, abs)
}

func resolveCredentials(idFlag, keyFlag string) (*credentials, error) {
	id := strings.TrimSpace(idFlag)
	key := strings.TrimSpace(keyFlag)
	if id == "" {
		id = strings.TrimSpace(os.Getenv(envAPIID))
	}
	if key == "" {
		key = strings.TrimSpace(os.Getenv(envAPIKey))
	}
	if id == "" || key == "" {
		return nil, fmt.Errorf("API ID and key must be provided via flags or environment (%s, %s)", envAPIID, envAPIKey)
	}
	return &credentials{ID: id, Key: key}, nil
}

// chooseBaseURL picks the correct Veracode API base URL based on the API ID/key prefixes.
// If the API ID starts with "vera01ei-" and the API key starts with "vera01es-" you must use api.veracode.eu,
// otherwise api.veracode.com, per Veracode docs [https://docs.veracode.com/r/c_enabling_hmac].
func chooseBaseURL(apiID, apiKey string) string {
	if strings.HasPrefix(apiID, "vera01ei-") && strings.HasPrefix(apiKey, "vera01es-") {
		return "https://api.veracode.eu"
	}
	return "https://api.veracode.com"
}

// signRequestWithHMAC signs the request using an HMAC-SHA256 scheme compatible
// with Veracode's HMAC authentication, as described in:
// https://docs.veracode.com/r/c_enabling_hmac
func signRequestWithHMAC(req *http.Request, creds *credentials) error {
	authHeader, err := calculateVeracodeAuthorizationHeader(req.URL, req.Method, creds.ID, creds.Key)
	if err != nil {
		return fmt.Errorf("failed to calculate HMAC header: %w", err)
	}
	req.Header.Set("Authorization", authHeader)

	return nil
}

// calculateVeracodeAuthorizationHeader matches the HMAC algorithm used in the
// existing Veracode CLI workspace to ensure compatibility.
func calculateVeracodeAuthorizationHeader(apiURL *url.URL, httpMethod, apiKeyID, apiKeySecret string) (string, error) {
	nonce, err := createVeracodeNonce(veracodeNonceSize)
	if err != nil {
		return "", err
	}

	secret, err := fromHexString(apiKeySecret)
	if err != nil {
		return "", err
	}

	timestampMilliseconds := strconv.FormatInt(time.Now().UnixMilli(), 10)
	data := fmt.Sprintf(veracodeDataFormat, apiKeyID, apiURL.Hostname(), apiURL.RequestURI(), httpMethod)
	dataSignature := calculateVeracodeSignature(secret, nonce, []byte(timestampMilliseconds), []byte(data))
	return fmt.Sprintf(veracodeHeaderFormat, veracodeHMACSHA256, apiKeyID, timestampMilliseconds, nonce, dataSignature), nil
}

func createVeracodeNonce(size int) ([]byte, error) {
	nonce := make([]byte, size)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return nonce, nil
}

func fromHexString(input string) ([]byte, error) {
	decoded, err := hex.DecodeString(input)
	if err != nil {
		return nil, err
	}
	return decoded, nil
}

func calculateVeracodeSignature(key, nonce, timestamp, data []byte) []byte {
	encryptedNonce := hmac256(nonce, key)
	encryptedTimestampMilliseconds := hmac256(timestamp, encryptedNonce)
	signingKey := hmac256([]byte(veracodeRequestVersionString), encryptedTimestampMilliseconds)
	return hmac256(data, signingKey)
}

func hmac256(message, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil)
}

type application struct {
	ID   string
	Name string
}

func fetchAllApplications(ctx context.Context, client *http.Client, baseURL string, creds *credentials) ([]application, error) {
	var all []application
	page := 0
	for {
		u, err := url.Parse(baseURL + "/appsec/v1/applications")
		if err != nil {
			return nil, err
		}
		q := u.Query()
		q.Set("page", fmt.Sprintf("%d", page))
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		if err := signRequestWithHMAC(req, creds); err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")

		log.Printf("Applications API request: %s %s", req.Method, req.URL.String())

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.Body != nil {
			defer resp.Body.Close()
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			log.Printf("Applications API non-200: %s, body: %s", resp.Status, string(body))
			return nil, fmt.Errorf("applications API returned %s", resp.Status)
		}

		var ar applicationsResponse
		if err := json.NewDecoder(resp.Body).Decode(&ar); err != nil {
			return nil, err
		}
		for _, a := range ar.Embedded.Applications {
			app := application{
				ID:   a.ID,
				Name: a.Profile.Name,
			}
			if debug {
				log.Printf("Discovered application: ID=%s, Name=%q", app.ID, app.Name)
			}
			all = append(all, app)
		}

		if ar.Page.Number >= ar.Page.TotalPages-1 {
			break
		}
		page++
	}
	return all, nil
}

type finding struct {
	Details struct {
		ComponentFilename string `json:"component_filename"`
		Version           string `json:"version"`
		CVE               struct {
			Name  string `json:"name"`
			CVSS3 *struct {
				Score *float64 `json:"score"`
			} `json:"cvss3"`
			Exploitability *struct {
				EPSSScore      *float64 `json:"epss_score"`
				EPSSPercentile *float64 `json:"epss_percentile"`
			} `json:"exploitability"`
		} `json:"cve"`
	} `json:"finding_details"`
}

func fetchAllSCAFindings(ctx context.Context, client *http.Client, baseURL string, creds *credentials, appGUID string) ([]finding, error) {
	var all []finding
	page := 0
	for {
		u, err := url.Parse(baseURL + "/appsec/v2/applications/" + url.PathEscape(appGUID) + "/findings")
		if err != nil {
			return nil, err
		}
		q := u.Query()
		q.Set("page", fmt.Sprintf("%d", page))
		q.Set("scan_type", "SCA") // only SCA findings
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		if err := signRequestWithHMAC(req, creds); err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")

		log.Printf("Findings API request: %s %s", req.Method, req.URL.String())

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.Body != nil {
			defer resp.Body.Close()
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			log.Printf("Findings API non-200: %s, body: %s", resp.Status, string(body))
			return nil, fmt.Errorf("findings API returned %s", resp.Status)
		}

		var fr findingsResponse
		if err := json.NewDecoder(resp.Body).Decode(&fr); err != nil {
			return nil, err
		}
		if debug {
			log.Printf("Findings page %d for app %s: %d findings", fr.Page.Number, appGUID, len(fr.Embedded.Findings))
			if len(fr.Embedded.Findings) > 0 {
				sample, _ := json.MarshalIndent(fr.Embedded.Findings[0], "", "  ")
				log.Printf("Sample finding for app %s: %s", appGUID, string(sample))
			}
		}
		for _, f := range fr.Embedded.Findings {
			all = append(all, finding{
				Details: f.Details,
			})
		}

		if fr.Page.Number >= fr.Page.TotalPages-1 {
			break
		}
		page++
	}
	return all, nil
}

// writeCSV was replaced by streaming CSV writes directly in main to reduce memory usage.
