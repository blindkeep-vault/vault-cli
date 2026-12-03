use super::*;

// --- Existing commands ---

pub fn run_notarize(
    _client: &reqwest::blocking::Client,
    api_url: &str,
    token: &str,
    input: &str,
    item_id: Option<&str>,
    output: Option<PathBuf>,
    rfc3161: bool,
) {
    // Determine if input is a hex hash or a file path
    let content_hash = if input.len() == 64 && input.chars().all(|c| c.is_ascii_hexdigit()) {
        input.to_string()
    } else {
        let path = PathBuf::from(input);
        if !path.exists() {
            eprintln!("error: '{}' is not a file or a 64-char hex hash", input);
            std::process::exit(1);
        }
        eprintln!("Hashing {}...", input);
        let data = std::fs::read(&path).unwrap_or_else(|e| {
            eprintln!("error reading {}: {}", input, e);
            std::process::exit(1);
        });
        let hash = Sha256::digest(&data);
        hex::encode(hash)
    };

    eprintln!("Content hash: {}", content_hash);

    let mut body = serde_json::json!({ "content_hash": content_hash });
    if let Some(id) = item_id {
        body["item_id"] = serde_json::Value::String(id.to_string());
    }

    let vc = VaultClient::new(api_url, token);
    let result: serde_json::Value = vc
        .post_json("/notarizations", &body)
        .json()
        .expect("invalid JSON");

    let notarization_id = result["id"].as_str().unwrap();
    eprintln!("Notarization created: {}", notarization_id);

    // Fetch certificate
    let cert_resp = vc.get_raw(&format!("/notarizations/{}/certificate", notarization_id));

    if !cert_resp.status().is_success() {
        eprintln!("warning: could not fetch certificate");
        return;
    }

    let cert: serde_json::Value = cert_resp.json().expect("invalid certificate JSON");
    let cert_json = serde_json::to_string_pretty(&cert).unwrap();

    let out_path = default_cert_path(output, notarization_id);
    std::fs::write(&out_path, &cert_json).unwrap_or_else(|e| {
        eprintln!("error writing {}: {}", out_path.display(), e);
        std::process::exit(1);
    });
    eprintln!("Certificate saved to {}", out_path.display());

    if rfc3161 {
        let tsr_resp = vc.get_raw(&format!("/notarizations/{}/tsr", notarization_id));
        if !tsr_resp.status().is_success() {
            eprintln!(
                "warning: could not fetch RFC 3161 TSR (HTTP {})",
                tsr_resp.status()
            );
            return;
        }
        // The TSA certificate depends on the notary key that signed the row,
        // so point at that key's certificate rather than the current one.
        let tsa_cert_path = tsr_resp
            .headers()
            .get("x-notary-key-id")
            .and_then(|v| v.to_str().ok())
            .map(|id| format!("/notary/tsa-cert/{id}.pem"))
            .unwrap_or_else(|| "/notary/tsa-cert.pem".to_string());
        let tsr_bytes = tsr_resp.bytes().unwrap_or_else(|e| {
            eprintln!("error reading TSR body: {}", e);
            std::process::exit(1);
        });
        let tsr_path = out_path.with_extension("tsr");
        std::fs::write(&tsr_path, &tsr_bytes).unwrap_or_else(|e| {
            eprintln!("error writing {}: {}", tsr_path.display(), e);
            std::process::exit(1);
        });
        eprintln!("RFC 3161 TSR saved to {}", tsr_path.display());
        eprintln!();
        eprintln!("To verify:");
        eprintln!("  curl -s {}{} > tsa.pem", api_url, tsa_cert_path);
        eprintln!(
            "  openssl ts -verify -in {} -data <original-file> -CAfile tsa.pem",
            tsr_path.display()
        );
    }
}

/// The notary keys a verifier trusts: the `--key` values if any were given,
/// otherwise the BlindKeep notary keys built into vault-core. A `--key` is a
/// 32-byte Ed25519 public key in base64 (as `/notary/key` returns it) or hex.
pub fn trusted_keys(keys: &[String]) -> Vec<vault_core::notary::TrustedKey> {
    if keys.is_empty() {
        return vault_core::notary::builtin_keys();
    }
    keys.iter()
        .map(|k| {
            let bytes = if k.len() == 64 && k.chars().all(|c| c.is_ascii_hexdigit()) {
                hex::decode(k).ok()
            } else {
                STANDARD.decode(k).ok()
            };
            let pk: [u8; 32] = bytes.and_then(|b| b.try_into().ok()).unwrap_or_else(|| {
                eprintln!("error: --key {k} is not a 32-byte key in base64 or hex");
                std::process::exit(1);
            });
            vault_core::notary::TrustedKey::current(pk)
        })
        .collect()
}

/// One line per check of a certificate report, for `notarize verify` and
/// `log verify`.
pub fn describe_report(r: &vault_core::notary::CertificateReport) -> Vec<String> {
    use vault_core::notary::KeyStatus;
    let mark = |ok: bool| if ok { "[PASS]" } else { "[FAIL]" };
    let id = r
        .key_id
        .as_deref()
        .map(|id| format!(" {id}"))
        .unwrap_or_default();
    let key_line = match r.key_status {
        KeyStatus::Current => format!("[PASS] Signed by notary key{id} (current)"),
        KeyStatus::Retired if r.key_in_validity == Some(true) => {
            format!("[PASS] Signed by notary key{id} (retired, in use when signed)")
        }
        KeyStatus::Retired => format!("[FAIL] Signed by notary key{id} after it was retired"),
        KeyStatus::Revoked => format!(
            "[WARN] Signed by revoked notary key{id}: trust it only if an RFC 3161 anchor \
             from before the revocation covers it (check with openssl ts -verify)"
        ),
        KeyStatus::Unknown => {
            "[FAIL] Signing key isn't a trusted notary key (see --key)".to_string()
        }
    };
    vec![
        format!("{} Ed25519 signature", mark(r.signature)),
        format!("{} Merkle inclusion proof", mark(r.inclusion)),
        key_line,
    ]
}

/// Verify a certificate offline. Exits 0 when it's valid, 1 when it isn't,
/// and 2 when it's signed by a revoked key and needs an anchor to settle it.
pub fn run_verify(
    certificate_path: &std::path::Path,
    document: Option<&std::path::Path>,
    keys: &[String],
) {
    use vault_core::notary::Verdict;

    let cert_json = std::fs::read_to_string(certificate_path).unwrap_or_else(|e| {
        eprintln!("error reading {}: {}", certificate_path.display(), e);
        std::process::exit(1);
    });
    let cert: serde_json::Value = serde_json::from_str(&cert_json).unwrap_or_else(|e| {
        eprintln!("error parsing certificate: {}", e);
        std::process::exit(1);
    });

    let mut document_ok = true;
    if let Some(doc_path) = document {
        let data = std::fs::read(doc_path).unwrap_or_else(|e| {
            eprintln!("error reading {}: {}", doc_path.display(), e);
            std::process::exit(1);
        });
        let hash_hex = hex::encode(Sha256::digest(&data));
        let cert_hash = cert["content_hash"].as_str().unwrap_or("");
        document_ok = hash_hex == cert_hash;
        if document_ok {
            eprintln!("[PASS] Document hash matches certificate");
        } else {
            eprintln!("[FAIL] Document hash mismatch");
            eprintln!("  Document: {}", hash_hex);
            eprintln!("  Certificate: {}", cert_hash);
        }
    }

    let report =
        vault_core::notary::verify_certificate(&cert, &trusted_keys(keys)).unwrap_or_else(|e| {
            eprintln!("[FAIL] {e}");
            std::process::exit(1);
        });
    for line in describe_report(&report) {
        eprintln!("{line}");
    }

    eprintln!();
    eprintln!(
        "Notarization ID: {}",
        cert["notarization_id"].as_str().unwrap_or("?")
    );
    eprintln!("Timestamp: {}", cert["timestamp"].as_str().unwrap_or("?"));
    eprintln!(
        "Tree index: {} / size: {}",
        cert["tree_index"], cert["tree_size"]
    );
    if report.anchors > 0 {
        eprintln!(
            "Anchors: {} RFC 3161 anchor(s), not checked here",
            report.anchors
        );
    }

    match report.verdict {
        Verdict::Valid if document_ok => eprintln!("\nCertificate is valid."),
        Verdict::Valid | Verdict::Invalid => {
            eprintln!("\nCertificate is NOT valid.");
            std::process::exit(1);
        }
        Verdict::Unverifiable => {
            eprintln!("\nCertificate can't be verified offline: its key is revoked.");
            std::process::exit(2);
        }
    }
}

/// Compare `api_url`'s `/notary/keys` with the key list built into the CLI.
pub fn run_check_notary_keys(client: &reqwest::blocking::Client, api_url: &str) {
    let url = format!("{}/notary/keys", api_url.trim_end_matches('/'));
    let body: serde_json::Value = client
        .get(&url)
        .send()
        .and_then(|r| r.error_for_status())
        .and_then(|r| r.json())
        .unwrap_or_else(|e| {
            eprintln!("error fetching {url}: {e}");
            std::process::exit(1);
        });
    let server = vault_core::notary::parse_server_keys(&body).unwrap_or_else(|e| {
        eprintln!("error reading {url}: {e}");
        std::process::exit(1);
    });
    let published = vault_core::notary::builtin_keys();
    let diffs = vault_core::notary::compare_key_lists(&published, &server);
    if diffs.is_empty() {
        eprintln!(
            "[PASS] {url} matches the {} published notary key(s)",
            published.len()
        );
        return;
    }
    for d in &diffs {
        eprintln!("[FAIL] {d}");
    }
    std::process::exit(1);
}

pub fn run_list_notarizations(_client: &reqwest::blocking::Client, api_url: &str, token: &str) {
    let vc = VaultClient::new(api_url, token);
    let rows: Vec<serde_json::Value> = vc.get("/notarizations").json().expect("invalid JSON");

    if rows.is_empty() {
        eprintln!("No notarizations found.");
        return;
    }

    println!("{:<38} {:<26} {:<18}", "ID", "TIMESTAMP", "HASH (short)");
    println!("{}", "-".repeat(82));
    for r in &rows {
        let id = r["id"].as_str().unwrap_or("?");
        let ts = r["timestamp"].as_str().unwrap_or("?");
        let hash = r["content_hash"].as_str().unwrap_or("?");
        let hash_short = if hash.len() > 16 { &hash[..16] } else { hash };
        println!("{:<38} {:<26} {}...", id, ts, hash_short);
    }
}

/// Resolve the JSON certificate path, defaulting to `notarization-<id8>.json`
/// and appending `.json` to any caller-supplied path with no extension — so
/// the JSON cert and the sibling `<stem>.tsr` (emitted via `with_extension`)
/// always share a stem.
fn default_cert_path(output: Option<PathBuf>, notarization_id: &str) -> PathBuf {
    let mut p = output
        .unwrap_or_else(|| PathBuf::from(format!("notarization-{}.json", &notarization_id[..8])));
    if p.extension().is_none() {
        p.set_extension("json");
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "abcdef0123456789";

    #[test]
    fn default_path_used_when_output_is_none() {
        assert_eq!(
            default_cert_path(None, ID),
            PathBuf::from("notarization-abcdef01.json")
        );
    }

    #[test]
    fn extensionless_output_gets_json_appended() {
        assert_eq!(
            default_cert_path(Some(PathBuf::from("/tmp/foo")), ID),
            PathBuf::from("/tmp/foo.json")
        );
    }

    #[test]
    fn explicit_json_extension_is_unchanged() {
        assert_eq!(
            default_cert_path(Some(PathBuf::from("/tmp/foo.json")), ID),
            PathBuf::from("/tmp/foo.json")
        );
    }

    #[test]
    fn non_json_extension_is_respected() {
        assert_eq!(
            default_cert_path(Some(PathBuf::from("/tmp/foo.pdf")), ID),
            PathBuf::from("/tmp/foo.pdf")
        );
    }

    #[test]
    fn tsr_sibling_shares_stem_for_extensionless_output() {
        // Regression for #23: stems must match between JSON and TSR.
        let cert = default_cert_path(Some(PathBuf::from("/tmp/foo")), ID);
        let tsr = cert.with_extension("tsr");
        assert_eq!(cert.file_stem(), tsr.file_stem());
    }
}
