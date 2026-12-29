use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use chrono::Utc;
use pantau_core::{RawLog, Severity};
use pantau_detect::{Engine, load_rules_dir};
use pantau_enrich::Enricher;
use pantau_respond::{Responder, ResponderConfig};
use pantau_store::{CreateAction, EventQuery, HashChainArchive, Store};

#[tokio::test]
async fn end_to_end_sample_attack_pipeline_and_archive_verification() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf();

    let specs = load_rules_dir(&repo_root.join("rules")).expect("load built-in rules");
    let mut engine = Engine::new(specs).expect("compile rules");
    let enricher = Enricher::load(
        Some(&repo_root.join("assets.example.yaml")),
        Some(&repo_root.join("threat_intel.example.txt")),
    )
    .expect("load enrichment");

    let temp_dir = std::env::temp_dir().join(format!(
        "pantau-e2e-{}",
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::create_dir_all(&temp_dir).unwrap();
    let db_path = temp_dir.join("e2e.db");
    let archive_path = temp_dir.join("archive.jsonl");

    let store = Store::open(&db_path).await.unwrap();
    let mut archive = HashChainArchive::open(&archive_path).unwrap();
    let responder = Responder::new(ResponderConfig::default()).unwrap();

    let sample = fs::read_to_string(repo_root.join("testdata/sample_attack.log")).unwrap();
    let mut events = Vec::new();
    for line in sample.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let raw = RawLog::new(None, trimmed);
        archive.append(raw.received, &raw.data).unwrap();
        let mut ev = pantau_parser::parse(&raw);
        enricher.enrich(&mut ev);
        events.push(ev);
    }
    archive.flush().unwrap();
    store.insert_events_batch(&events).await.unwrap();

    let mut fired_rules = HashSet::new();
    for ev in &events {
        for alert in engine.evaluate(ev) {
            fired_rules.insert(alert.rule_id.clone());
            store.insert_alert(&alert).await.unwrap();

            if alert.severity >= Severity::High
                && let Some(ip_str) = alert.group.get("src.ip")
                && let Ok(ip) = ip_str.parse()
                && !responder.is_whitelisted(ip)
                && !store
                    .has_active_block_action(ip_str, Utc::now())
                    .await
                    .unwrap()
            {
                store
                    .create_action(&CreateAction {
                        alert_id: None,
                        case_id: None,
                        target_ip: ip_str.clone(),
                        action: "block_ip".to_string(),
                        target_device: responder.target_label(),
                        ttl_secs: responder.default_ttl_secs() as i64,
                        status: "pending_approval".to_string(),
                        reason: alert.rule_id.clone(),
                    })
                    .await
                    .unwrap();
            }
        }
    }

    // All expected rules from sample_attack.log must fire.
    for expected in [
        "UC-01", "UC-02", "UC-03", "UC-03B", "UC-04", "UC-05", "UC-06", "UC-07", "UC-08",
        "UC-09", "UC-12",
    ] {
        assert!(
            fired_rules.contains(expected),
            "expected rule {expected} to trigger, got {:?}",
            fired_rules
        );
    }

    // Enriched fields must persist in SQLite.
    let ti_events = store
        .search_events(&EventQuery {
            src_ip: Some("203.0.113.99".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ti_events.len(), 1);
    assert!(ti_events[0].threat_intel_match);

    // Action deduplication: each external attacker IP gets at most one pending block action.
    let actions = store
        .list_actions(Some("pending_approval"), 50)
        .await
        .unwrap();
    let unique_ips: HashSet<&str> = actions.iter().map(|a| a.target_ip.as_str()).collect();
    assert_eq!(
        actions.len(),
        unique_ips.len(),
        "duplicate pending actions found: {:?}",
        actions
    );

    // SHA-256 hash-chain archive must pass full integrity verification.
    drop(archive);
    let report = HashChainArchive::verify(&archive_path).unwrap();
    assert!(report.valid, "archive verify failed: {:?}", report.error);
    assert_eq!(report.records_checked as usize, events.len());

    drop(store);
    let _ = fs::remove_dir_all(&temp_dir);
}
