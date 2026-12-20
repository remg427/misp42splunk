# MISP42 and native threat intelligence in Splunk Enterprise Security

This **6.1.1** fork extends [MISP42 6.1.0](https://github.com/remg427/misp42splunk/tree/b4ca7c61a5b1c9c7db4482b6b04823599f6258ad) to address [issue #286](https://github.com/remg427/misp42splunk/issues/286). It retains the `misp42splunk` app ID, so installing the package upgrades the existing add-on on your search head.

This guide covers the **native threat intelligence framework** in Splunk Enterprise Security (ES). Threat Intelligence Management (Cloud) uses a separate import process.

## Set up the integration in a staging environment

1. Confirm that the ES search head supports **Python 3.13**, as required by `commands.conf` on the 6.1.0 branch. Check that the KV Store and the ES `threatlist` and `threat_intelligence_manager` modular inputs are available. Verify access to MISP and to data mapped to the Splunk Common Information Model (CIM). The upstream branch requires MISP 2.5.40 or later.
2. Follow your Splunk backup procedure to save a restorable copy of the installed version, `local/`, permissions and KV Store data. Test the upgrade on a staging search head first. For a search head cluster, use the deployer and check the lookup preservation settings.
3. Build the package with `python3 tools/build_es.py`. In **Manage Apps → Install app from file**, select `dist/misp42splunk-6.1.1.tgz` and choose the option to upgrade the existing app. Restart Splunk if prompted. The `misp42splunk-6.1.0.tgz` file in the repository root contains the original release.
4. In **MISP42 → Configuration → Enterprise Security**, enter one or more names from **MISP instances**, separated by commas. The default is `default_misp`. The API key stays in the MISP42 credential store. Enable TLS certificate verification for each instance. Choose filters that comply with your security operations center’s sharing policies and save the settings.
5. Sign in with the account that will run the synchronization. Open Search in MISP42 and run the following preview. Both preview commands read from MISP and leave all lookups unchanged.

```spl
| mispessync
| stats count by misp_instance ioc_type
```

To preview a single instance, run `| mispgetioc misp_instance=default_misp last=1d output=es`. This command uses the search parameters independently of the filters on the Enterprise Security tab.

## Connect the five native data sources

In **Settings → Searches, reports, and alerts**, filter by the `misp42splunk` app. All new scheduled searches and inputs are disabled by default.

1. Enable **MISP42 - Refresh ES indicators** and confirm that a run completes successfully. To load the first snapshot immediately, run the saved search’s SPL in the MISP42 app. The refresh replaces only the contents of the dedicated `misp42_es_ioc` KV Store collection.
2. Enable the **MISP42 - Export … intel** searches for the indicator types you use. Run the first export and inspect the results with `| inputlookup misp42_es_ip_intel | head 10`. Substitute the appropriate lookup name for each feed. The existing `MISP_*_intel_last1d` searches run independently.
3. In **ES 8.5 → Configure → Threat intelligence → Data sources**, enable the corresponding sources defined in [inputs.conf](../package/default/inputs.conf). In ES 7, go to **Configure → Data Enrichment → Threat Intelligence Management**. If the add-on’s sources are missing from the list, check the effective configuration first.
   - To enable the inputs in MISP42, set `disabled = 0` in `local/inputs.conf` for the required stanzas only.
   - If your deployment requires you to create the sources in ES, leave the corresponding MISP42 inputs disabled. Select **+ Data source**, choose `threatlist`, enable **Is Threat Intelligence** and enter the lookup URL from the table below. Register each source only once.
4. Check the native **Threat Matching** searches and confirm that CIM data is available for each match field. If you use native matching alone, leave the five optional `MISP42 - … - Rule` searches disabled.

| MISP attributes | Lookup definition URL | ES collection | Match fields |
| --- | --- | --- | --- |
| `ip-src`, `ip-dst`, IP address from `domain\|ip` | `lookup://misp42_es_ip_intel` | `ip_intel` | `ip` |
| `domain`, `hostname`, domain from `domain\|ip` | `lookup://misp42_es_domain_intel` | `ip_intel` | `domain` |
| `url`, `user-agent` | `lookup://misp42_es_http_intel` | `http_intel` | `url`, `http_user_agent` |
| `filename`, `md5`, `sha1`, `sha256`, `sha512` and composite attributes that pair a filename with one of these hashes | `lookup://misp42_es_file_intel` | `file_intel` | `file_name`, `file_hash` |
| `email-src`, `email-subject` | `lookup://misp42_es_email_intel` | `email_intel` | `src_user`, `subject` |

Each [CSV file](../package/lookups) contains one indicator per row. Unused match fields are blank. The `description` field identifies the MISP instance, event ID and attribute UUID. It also includes the event URL if it is a valid HTTPS link.

For more context, open **MISP42 → Enterprise Security** and select an indicator. The dashboard reads the event UUID, event description, organization, tags, threat level, confidence and observation period from the MISP42 KV Store when MISP provides them.

### Verify ingestion and matching

ES processes the CSV files asynchronously. In **Threat findings** or **Threat Artifacts**, search by *Intel Source ID*. A row in the CSV confirms that MISP42 exported the indicator. A row in the ES collection confirms that ES imported it. An entry in Threat Activity also requires a matching event.

```spl
| inputlookup ip_intel
| search threat_key="misp42_es_*" OR description="MISP42 *"
| table threat_key ip domain weight description
```

Repeat the lookup for `http_intel`, `file_intel` and `email_intel` using the fields in the table. In your test environment, choose an approved indicator that appears in both MISP and your CIM events during the selected time range. Check **Threat Activity** after the next matching cycle.

```spl
index=threat_activity earliest=-24h threat_key="misp42_es_*"
| stats count latest(_time) AS last_seen by threat_key threat_match_field threat_match_value
```

If your deployment assigns a different `threat_key`, use the value returned by the first lookup and adjust the dashboard panels accordingly. Check the job scheduler, `threatlist.log` and `threat_intelligence_manager.log`. Access to `_internal`, `threat_activity`, `notable` and the ES lookups also affects what the dashboard displays.

```spl
index=_internal earliest=-24h sourcetype=scheduler app=misp42splunk savedsearch_name="MISP42 -*"
| stats latest(status) AS status latest(result_count) AS results latest(_time) AS last_run by savedsearch_name
```

## Filters and indicator lifecycle

### Select indicators

- The ES profile enforces `published=true`, `to_ids=true`, `deleted=false` and MISP warning lists. Tag filters support taxonomies and TLP labels. MISP42 combines included tags with OR and excludes tags with NOT. Blank fields add no restrictions. MISP42 does not infer sharing permissions from TLP labels.
- Set the indicator weight to a value from 1 to 100. The default is 60. MISP supplies the confidence value when available. To apply indicator decay, specify a MISP decay model ID that exists on all selected instances. You can also set a threshold from 0 to 100.
- By default, MISP42 retrieves indicators from events published in the last 30 days. You can filter by organization, attribute type and threat level. The JSON field accepts `category`, `eventid`, `eventinfo`, `value`, `uuid`, `first_seen`, `last_seen`, `sharinggroup`, `attribute_timestamp` and `object_relation`. For example, `{"category":"Network activity","attribute_timestamp":"7d"}` selects network activity attributes updated in the last seven days. MISP42 passes the JSON to MISP as data.

### Schedule refreshes and exports

- The full refresh runs at minute 02 of every hour. It reconciles all selected instances and removes withdrawn, expired or filtered-out attributes from the next snapshot. It groups indicators by type and value, retaining the number of sources and the context of the most recently modified attribute. An indicator stays active as long as at least one source still provides it.
- The optional **MISP42 - Update changed ES indicators** search runs at minute 32. It reads changes from the past hour with `| mispessync changed_since=1h`, inserts new records and updates existing records when the incoming data is newer. **Keep the full refresh enabled.** The next full refresh reconciles withdrawals, old values, filter changes and exact source counts.
- The five CSV exports run at staggered times during minutes 22–26 and 52–56 of each hour. The ES inputs poll every 1800 seconds. Adjust the saved searches’ cron schedules and the data source intervals to suit your data volume and processing times. Avoid overlap between the two KV Store writes and the exports. Interrupted or concurrent writes can leave the KV Store partially updated.

### Monitor failures and retention

- The command stops before returning any records if a single instance fails, the MISP count differs from the number of records retrieved, a page repeats or a MISP42 limit interrupts retrieval. Check the MISP role’s REST limits, changes during the import and the add-on’s global limits. Shorten the time window if the volume is too high. A **successful search with no results** returns only the `ioc_type=empty` marker, which the feeds exclude.
- The exports and optional rules use the `misp42_es_ttl` macro to ignore rows older than 7200 seconds. An export with no indicators for a given type creates an empty file. If the export stops running, the previous file remains on disk. Monitor the scheduled searches as well as the files.
- **ES manages retention of imported indicators independently.** Check the expiration and cleanup policies in ES. MISP42 leaves the shared native collections intact.

## Permissions and limitations

The owner of the refresh search must be able to run scheduled searches, read credentials with `list_storage_passwords` and write to the cache. The export searches need read access to the KV Store and write access to the CSV files.

By default, only `admin` and `sc_admin` can change operational settings and write data. If you use a dedicated service account, adjust the access control lists in `metadata/local.meta` and verify the effective permissions. The `ess_admin` and `ess_analyst` roles can also read the lookups. Confirm that the account running the ES modular inputs can read them. Restrict CSV distribution in the knowledge bundle and access to ES indexes according to the sensitivity of the indicators.

### Optional CIM rules

The optional CIM rules generate a medium-severity notable event or finding for IP address, DNS query, URL, file hash and email sender matches. They use a 15-minute window with a five-minute delay. Running them alongside native matching can generate duplicates.

The rules require exact matches. They do not support wildcards, CIDR ranges or DNS suffix matching. IPv6 addresses must use canonical compressed notation. The rules do not write to MISP. Existing alert actions for creating events or recording sightings operate independently. Configure risk-based alerting (RBA) according to your local ES policy.

## Build, test and roll back

Run the following commands in a virtual environment.

```sh
python3 -m pip install -r tests/requirements-test.txt
python3 -m pytest -q
python3 tools/build_es.py
```

The offline build verifies the original package hash, preserves the UCC 6.6.0 runtime and adds only the reviewed files from the fork and the CSV headers. Automatic Splunkbase update checks are disabled for this build. Monitor upstream releases and revalidate the changes when you upgrade. The tests use the bundled Splunk SDK and simulate HTTP requests and responses. Final validation requires a search head running ES with access to a live MISP instance.

To roll back, first disable the fork’s data sources and the `MISP42 - …` scheduled searches. Follow your deployment procedure to restore the previous version and its configuration. Work with your ES administrator to determine whether to remove indicators from the `misp42_es_*` sources only. Preserve all other feeds and alert history.

## References

- [Add native threat intelligence sources in ES 8.5](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/threat-intelligence/add-new-threat-intelligence-sources-in-splunk-enterprise-security)
- [Supported indicator types and CSV headers](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/threat-intelligence/supported-types-of-threat-intelligence-in-splunk-enterprise-security)
- [Use custom lookup files in ES 7.2](https://help.splunk.com/en/splunk-enterprise-security-7/administer/7.2/threat-intelligence/add-threat-intelligence-with-a-custom-lookup-file-in-splunk-enterprise-security)
- [Splunk TA-misp_es example](https://github.com/splunk/TA-misp_es/tree/f04e8e9a93bff7caa2524087ef16ee1f37a56761)
