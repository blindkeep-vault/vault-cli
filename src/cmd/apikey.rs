use super::*;

// --- API Key management ---

pub fn run_apikey(client: &reqwest::blocking::Client, api_url: &str, action: crate::ApikeyAction) {
    match action {
        crate::ApikeyAction::Create {
            name,
            read_only,
            scoped,
            expires,
            scope,
        } => run_apikey_create(
            client,
            api_url,
            &name,
            read_only,
            scoped,
            expires.as_deref(),
            scope.as_deref(),
        ),
        crate::ApikeyAction::List => run_apikey_list(api_url),
        crate::ApikeyAction::Revoke { id } => run_apikey_revoke(api_url, &id),
        crate::ApikeyAction::Grant { key_id, label } => {
            run_apikey_grant(client, api_url, &key_id, &label)
        }
        crate::ApikeyAction::Grants { key_id } => run_apikey_grants(api_url, &key_id),
        crate::ApikeyAction::Ungrant { key_id, label } => {
            run_apikey_ungrant(client, api_url, &key_id, &label)
        }
        crate::ApikeyAction::Rotate { key } => run_apikey_rotate(client, api_url, &key),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_apikey_create(
    client: &reqwest::blocking::Client,
    api_url: &str,
    name: &str,
    read_only: bool,
    scoped: bool,
    expires: Option<&str>,
    scope_tag: Option<&str>,
) {
    let session = load_session().unwrap_or_else(|| {
        eprintln!("error: not logged in. Run `vault-cli login` first");
        std::process::exit(1);
    });

    let vc = VaultClient::new(api_url, &session.jwt);

    #[allow(clippy::type_complexity)]
    let (secret, key_prefix, auth_key_hex, wrapped_master_key, encrypted_private_key, public_key): (
        vault_core::Zeroizing<[u8; 32]>,
        String,
        String,
        Option<Vec<u8>>,
        Vec<u8>,
        Option<Vec<u8>>,
    ) = if scoped {
        eprintln!("Generating scoped API key...");
        let prepared = vault_core::client::prepare_api_key_scoped().unwrap_or_else(|e| {
            eprintln!("error: {}", e);
            std::process::exit(1);
        });
        (
            prepared.secret,
            prepared.key_prefix,
            prepared.auth_key_hex,
            None,
            prepared.encrypted_private_key,
            Some(prepared.public_key.to_vec()),
        )
    } else {
        // Full-access key: wrap user's master key
        let password = prompt_password("Password (to wrap master key): ");
        eprintln!("Deriving master key...");
        let login = vault_core::client::prepare_login(&password, &session.client_salt)
            .unwrap_or_else(|e| {
                eprintln!("error: key derivation failed: {}", e);
                std::process::exit(1);
            });
        let master_key = unwrap_master_key_from_profile(client, &session, &login.master_key);

        eprintln!("Wrapping master key...");
        let prepared = vault_core::client::prepare_api_key_full(&master_key).unwrap_or_else(|e| {
            eprintln!("error: {}", e);
            std::process::exit(1);
        });

        // Get user's encrypted_private_key from /auth/me
        let me: serde_json::Value = vc.get("/auth/me").json().expect("invalid JSON");
        let epk = json_to_bytes(&me["encrypted_private_key"]);

        (
            prepared.secret,
            prepared.key_prefix,
            prepared.auth_key_hex,
            Some(prepared.wrapped_master_key),
            epk,
            None,
        )
    };

    let expires_at = expires.map(|e| {
        let now = time::OffsetDateTime::now_utc();
        let duration = parse_duration(e).unwrap_or_else(|err| {
            eprintln!("error: {}", err);
            std::process::exit(1);
        });
        vault_core::timestamp::to_rfc3339(now + duration)
    });

    let mut body = serde_json::json!({
        "name": name,
        "auth_key": auth_key_hex,
        "key_prefix": key_prefix,
        "encrypted_private_key": encrypted_private_key,
        "scopes": {"read_only": read_only},
    });
    if let Some(wmk) = &wrapped_master_key {
        body["wrapped_master_key"] = serde_json::json!(wmk);
    }
    if let Some(pk) = &public_key {
        body["public_key"] = serde_json::json!(pk);
    }
    if let Some(exp) = expires_at {
        body["expires_at"] = serde_json::Value::String(exp);
    }
    if let Some(tag) = scope_tag {
        if let Err(e) = vault_core::validate_scope_tag(tag) {
            eprintln!("error: invalid --scope: {e}");
            std::process::exit(1);
        }
        body["scope_tag"] = serde_json::json!(tag);
    }

    let result: serde_json::Value = vc
        .post_json("/api-keys", &body)
        .json()
        .expect("invalid JSON");
    // Build into a Zeroizing<String> so the encoded secret wipes on drop.
    // encode_string appends in place, avoiding the intermediate String that
    // URL_SAFE_NO_PAD.encode() would otherwise leak on the heap. Capacity
    // sized for the full output ("vk_" + 8 hex + "_" + 43 base64 = 55) to
    // avoid a reallocation mid-build.
    let mut display_key: vault_core::Zeroizing<String> =
        vault_core::Zeroizing::new(String::with_capacity(64));
    display_key.push_str("vk_");
    display_key.push_str(&hex::encode(&secret[..4]));
    display_key.push('_');
    URL_SAFE_NO_PAD.encode_string(secret.as_slice(), &mut display_key);

    eprintln!();
    eprintln!("API key created: {}", result["name"].as_str().unwrap_or(""));
    eprintln!("ID: {}", result["id"].as_str().unwrap_or(""));
    if scoped {
        eprintln!("Type: scoped (grant items with `vault-cli apikey grant`)");
    } else {
        eprintln!("Type: full access");
    }
    if read_only {
        eprintln!("Scope: read-only");
    }
    // Echoed from the server — closes the verify-on-write loop for the
    // #7 revocation-cascade tag. Named "Scope tag" to avoid colliding with
    // the existing "Scope: read-only" line above, which refers to the
    // unrelated RBAC `scopes` JSONB permissions map.
    //
    // Revalidate the echoed tag client-side: if a compromised or
    // misbehaving server returned a malformed tag we'd rather skip the
    // display line than print arbitrary bytes to the terminal, which
    // could smuggle ANSI escape sequences. The validator is the same
    // opaque-string check the CLI ran before sending, so a well-behaved
    // server always satisfies it.
    if let Some(tag) = result["scope_tag"]
        .as_str()
        .filter(|t| vault_core::validate_scope_tag(t).is_ok())
    {
        eprintln!("Scope tag: {tag}");
    }
    eprintln!();
    eprintln!("Key (shown once — store it securely):");
    eprintln!();
    println!("{}", display_key.as_str());
    eprintln!();
    eprintln!("Usage: export VAULT_API_KEY={}", display_key.as_str());
}

pub fn run_apikey_list(api_url: &str) {
    let session = load_session().unwrap_or_else(|| {
        eprintln!("error: not logged in");
        std::process::exit(1);
    });

    let vc = VaultClient::new(api_url, &session.jwt);
    let keys: Vec<serde_json::Value> = vc.get("/api-keys").json().expect("invalid JSON");

    if keys.is_empty() {
        eprintln!("No API keys found.");
        return;
    }

    println!(
        "{:<38} {:<20} {:<14} {:<10} LAST USED",
        "ID", "NAME", "PREFIX", "SCOPE"
    );
    println!("{}", "-".repeat(95));
    for k in &keys {
        let scope = if k["scopes"]["read_only"].as_bool() == Some(true) {
            "read-only"
        } else {
            "read-write"
        };
        let last_used = k["last_used_at"]
            .as_str()
            .map(|s| s[..10].to_string())
            .unwrap_or_else(|| "never".to_string());
        println!(
            "{:<38} {:<20} {:<14} {:<10} {}",
            k["id"].as_str().unwrap_or("?"),
            k["name"].as_str().unwrap_or("?"),
            k["key_prefix"].as_str().unwrap_or("?"),
            scope,
            last_used,
        );
    }
}

pub fn run_apikey_revoke(api_url: &str, id: &str) {
    let session = load_session().unwrap_or_else(|| {
        eprintln!("error: not logged in");
        std::process::exit(1);
    });

    let vc = VaultClient::new(api_url, &session.jwt);
    vc.delete(&format!("/api-keys/{}", id));
    eprintln!("API key revoked.");
}

pub fn run_apikey_grant(
    client: &reqwest::blocking::Client,
    api_url: &str,
    key_id: &str,
    label: &str,
) {
    let session = load_session().unwrap_or_else(|| {
        eprintln!("error: not logged in");
        std::process::exit(1);
    });

    let vc = VaultClient::new(api_url, &session.jwt);

    let password = prompt_password("Password: ");
    let login =
        vault_core::client::prepare_login(&password, &session.client_salt).unwrap_or_else(|e| {
            eprintln!("error: {}", e);
            std::process::exit(1);
        });

    // Find the API key's public key
    let keys: Vec<serde_json::Value> = vc.get("/api-keys").json().expect("invalid JSON");
    let api_key = keys
        .iter()
        .find(|k| k["id"].as_str() == Some(key_id))
        .unwrap_or_else(|| {
            eprintln!("error: API key '{}' not found", key_id);
            std::process::exit(1);
        });
    let api_pubkey = json_to_array32(&api_key["public_key"]).unwrap_or_else(|| {
        eprintln!("error: API key '{}' is not a scoped key", key_id);
        std::process::exit(1);
    });

    // Find the item by label
    let auth = AuthContext::Full {
        jwt: session.jwt.clone(),
        master_key: login.master_key,
        api_url: api_url.to_string(),
    };
    let secrets = fetch_and_decrypt_secrets(client, &auth);
    let (item_id, _, _) = secrets
        .iter()
        .find(|(_, blob, _)| blob.display_name() == label)
        .unwrap_or_else(|| {
            eprintln!("error: secret '{}' not found", label);
            std::process::exit(1);
        });

    // Fetch the item to get wrapped_key and nonce, then unwrap + re-wrap for API key
    let mk = match &auth {
        AuthContext::Full { master_key, .. } => master_key,
        _ => unreachable!(),
    };
    let user_id = load_session().map(|s| s.user_id).unwrap_or_default();
    let item: serde_json::Value = vc
        .get(&format!("/items/{}", item_id))
        .json()
        .expect("invalid JSON");
    let wrapped_key = json_to_bytes(&item["wrapped_key"]);
    let nonce = json_to_bytes(&item["nonce"]);

    let grant_wrap =
        vault_core::client::grant_item_to_api_key(mk, &user_id, &wrapped_key, &nonce, &api_pubkey)
            .unwrap_or_else(|e| {
                eprintln!("error wrapping key: {}", e);
                std::process::exit(1);
            });

    // POST the grant
    vc.post_json(
        &format!("/api-keys/{}/grants", key_id),
        &serde_json::json!({
            "item_id": item_id,
            "wrapped_key": grant_wrap.wrapped_key,
            "ephemeral_pubkey": grant_wrap.ephemeral_pubkey.to_vec(),
            "nonce": grant_wrap.nonce.to_vec(),
        }),
    );

    eprintln!("Granted '{}' to API key {}.", label, key_id);
}

pub fn run_apikey_grants(api_url: &str, key_id: &str) {
    let session = load_session().unwrap_or_else(|| {
        eprintln!("error: not logged in");
        std::process::exit(1);
    });

    let vc = VaultClient::new(api_url, &session.jwt);
    let grants: Vec<serde_json::Value> = vc
        .get(&format!("/api-keys/{}/grants", key_id))
        .json()
        .expect("invalid JSON");

    if grants.is_empty() {
        eprintln!("No items granted to this API key.");
        return;
    }

    println!("{:<38} {:<38} CREATED", "GRANT ID", "ITEM ID");
    println!("{}", "-".repeat(90));
    for g in &grants {
        println!(
            "{:<38} {:<38} {}",
            g["id"].as_str().unwrap_or("?"),
            g["item_id"].as_str().unwrap_or("?"),
            g["created_at"].as_str().map(|s| &s[..10]).unwrap_or("?"),
        );
    }
}

pub fn run_apikey_ungrant(
    client: &reqwest::blocking::Client,
    api_url: &str,
    key_id: &str,
    label: &str,
) {
    let session = load_session().unwrap_or_else(|| {
        eprintln!("error: not logged in");
        std::process::exit(1);
    });

    let vc = VaultClient::new(api_url, &session.jwt);

    let password = prompt_password("Password: ");
    let login =
        vault_core::client::prepare_login(&password, &session.client_salt).unwrap_or_else(|e| {
            eprintln!("error: {}", e);
            std::process::exit(1);
        });

    let auth = AuthContext::Full {
        jwt: session.jwt.clone(),
        master_key: login.master_key,
        api_url: api_url.to_string(),
    };
    let secrets = fetch_and_decrypt_secrets(client, &auth);
    let (target_item_id, _, _) = secrets
        .iter()
        .find(|(_, blob, _)| blob.display_name() == label)
        .unwrap_or_else(|| {
            eprintln!("error: secret '{}' not found", label);
            std::process::exit(1);
        });

    // Fetch grants for this key, find the one matching the item
    let grants: Vec<serde_json::Value> = vc
        .get(&format!("/api-keys/{}/grants", key_id))
        .json()
        .expect("invalid JSON");
    let grant = grants
        .iter()
        .find(|g| g["item_id"].as_str() == Some(target_item_id.as_str()))
        .unwrap_or_else(|| {
            eprintln!("error: '{}' is not granted to this API key", label);
            std::process::exit(1);
        });
    let grant_id = grant["id"].as_str().unwrap();

    vc.delete(&format!("/api-keys/{}/grants/{}", key_id, grant_id));
    eprintln!("Revoked '{}' from API key {}.", label, key_id);
}

pub fn run_apikey_rotate(_client: &reqwest::blocking::Client, api_url: &str, key_ref: &str) {
    let session = load_session().unwrap_or_else(|| {
        eprintln!("error: not logged in. Run `vault-cli login` first");
        std::process::exit(1);
    });

    let vc = VaultClient::new(api_url, &session.jwt);

    // Find the key to rotate by ID or prefix
    let keys: Vec<serde_json::Value> = vc.get("/api-keys").json().expect("invalid JSON");
    let old_key = keys
        .iter()
        .find(|k| k["id"].as_str() == Some(key_ref) || k["key_prefix"].as_str() == Some(key_ref))
        .unwrap_or_else(|| {
            eprintln!("error: API key '{}' not found", key_ref);
            std::process::exit(1);
        });

    let old_id = old_key["id"].as_str().unwrap().to_string();
    let old_name = old_key["name"].as_str().unwrap_or("").to_string();
    let old_scopes = old_key["scopes"].clone();
    let is_scoped = old_key["is_scoped"].as_bool() == Some(true);

    eprintln!("Rotating API key: {} ({})", old_name, old_id);

    // Generate new secret
    let mut secret = vault_core::Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *secret);

    let (wrapping_key, auth_key) = derive_api_key_keys(&secret).unwrap_or_else(|e| {
        eprintln!("error: {}", e);
        std::process::exit(1);
    });

    let key_prefix = format!("vk_{}", hex::encode(&secret[..4]));

    struct KeyMaterial {
        wrapped_master_key: Option<Vec<u8>>,
        encrypted_private_key: Vec<u8>,
        public_key: Option<Vec<u8>>,
    }

    let km = if is_scoped {
        let (privkey, pubkey) = generate_x25519_keypair();
        let wrapped_privkey = wrap_master_key(&wrapping_key, &MasterKey::from_bytes(*privkey))
            .unwrap_or_else(|e| {
                eprintln!("error wrapping private key: {}", e);
                std::process::exit(1);
            });
        KeyMaterial {
            wrapped_master_key: None,
            encrypted_private_key: wrapped_privkey,
            public_key: Some(pubkey.to_vec()),
        }
    } else {
        let password = prompt_password("Password (to wrap master key): ");
        eprintln!("Deriving master key...");
        let login = vault_core::client::prepare_login(&password, &session.client_salt)
            .unwrap_or_else(|e| {
                eprintln!("error: {}", e);
                std::process::exit(1);
            });

        let wmk = wrap_master_key(&wrapping_key, &login.master_key).unwrap_or_else(|e| {
            eprintln!("error: {}", e);
            std::process::exit(1);
        });

        let me_resp = vc.get_raw("/auth/me");
        if !me_resp.status().is_success() {
            eprintln!("error: session expired. Run `vault-cli login` again");
            std::process::exit(1);
        }
        let me: serde_json::Value = me_resp.json().expect("invalid JSON");
        let epk = json_to_bytes(&me["encrypted_private_key"]);

        KeyMaterial {
            wrapped_master_key: Some(wmk),
            encrypted_private_key: epk,
            public_key: None,
        }
    };

    let new_name = format!("{} (rotated)", old_name);

    let mut body = serde_json::json!({
        "name": new_name,
        "auth_key": hex::encode(auth_key),
        "key_prefix": key_prefix,
        "encrypted_private_key": km.encrypted_private_key,
        "scopes": old_scopes,
    });
    if let Some(wmk) = &km.wrapped_master_key {
        body["wrapped_master_key"] = serde_json::json!(wmk);
    }
    if let Some(pk) = &km.public_key {
        body["public_key"] = serde_json::json!(pk);
    }

    let new_key_resp: serde_json::Value = vc
        .post_json("/api-keys", &body)
        .json()
        .expect("invalid JSON");
    let new_id = new_key_resp["id"].as_str().unwrap().to_string();

    // Re-grant items if scoped
    if is_scoped {
        let new_pubkey = json_to_array32(&new_key_resp["public_key"]).unwrap_or_else(|| {
            eprintln!("error: new API key has invalid public key");
            std::process::exit(1);
        });

        // We need the master key to re-wrap items from source for the new API key.
        let password = prompt_password("Password (to re-grant items): ");
        let login = vault_core::client::prepare_login(&password, &session.client_salt)
            .unwrap_or_else(|e| {
                eprintln!("error: {}", e);
                std::process::exit(1);
            });
        let user_id = load_session().map(|s| s.user_id).unwrap_or_default();

        let grants_resp = vc.get_raw(&format!("/api-keys/{}/grants", old_id));
        if grants_resp.status().is_success() {
            let grants: Vec<serde_json::Value> = grants_resp.json().expect("invalid JSON");
            for grant in &grants {
                let item_id = grant["item_id"].as_str().unwrap_or("");

                // Fetch item to get wrapped_key + nonce
                let item_resp = vc.get_raw(&format!("/items/{}", item_id));
                let item: serde_json::Value = if item_resp.status().is_success() {
                    item_resp.json().unwrap_or_default()
                } else {
                    eprintln!("warning: could not fetch item {}, skipping grant", item_id);
                    continue;
                };

                let wrapped_key = json_to_bytes(&item["wrapped_key"]);
                let nonce = json_to_bytes(&item["nonce"]);

                // Unwrap item key and wrap for new API key's public key
                let grant_wrap = match vault_core::client::grant_item_to_api_key(
                    &login.master_key,
                    &user_id,
                    &wrapped_key,
                    &nonce,
                    &new_pubkey,
                ) {
                    Ok(g) => g,
                    Err(e) => {
                        eprintln!("warning: could not re-wrap item key for {}: {}", item_id, e);
                        continue;
                    }
                };

                let resp = vc.post_json_raw(
                    &format!("/api-keys/{}/grants", new_id),
                    &serde_json::json!({
                        "item_id": item_id,
                        "wrapped_key": grant_wrap.wrapped_key,
                        "ephemeral_pubkey": grant_wrap.ephemeral_pubkey.to_vec(),
                        "nonce": grant_wrap.nonce.to_vec(),
                    }),
                );

                if resp.status().is_success() {
                    eprintln!("  Re-granted item {}", item_id);
                } else {
                    eprintln!("warning: failed to re-grant item {}", item_id);
                }
            }
        }
    }

    // Revoke old key (use raw to avoid exiting on failure — the new key is already created)
    let del_resp = vc.delete_raw(&format!("/api-keys/{}", old_id));
    if !del_resp.status().is_success() {
        eprintln!(
            "warning: new key created but failed to revoke old key {}",
            old_id
        );
    }

    // Build into a Zeroizing<String> so the encoded secret wipes on drop.
    // encode_string appends in place, avoiding the intermediate String that
    // URL_SAFE_NO_PAD.encode() would otherwise leak on the heap. Capacity
    // sized for the full output ("vk_" + 8 hex + "_" + 43 base64 = 55) to
    // avoid a reallocation mid-build.
    let mut display_key: vault_core::Zeroizing<String> =
        vault_core::Zeroizing::new(String::with_capacity(64));
    display_key.push_str("vk_");
    display_key.push_str(&hex::encode(&secret[..4]));
    display_key.push('_');
    URL_SAFE_NO_PAD.encode_string(secret.as_slice(), &mut display_key);

    eprintln!();
    eprintln!("Rotated: {} -> {}", old_id, new_id);
    eprintln!("New key (shown once — store it securely):");
    eprintln!();
    println!("{}", display_key.as_str());
    eprintln!();
    eprintln!("Usage: export VAULT_API_KEY={}", display_key.as_str());
}

// --- Grant commands ---
