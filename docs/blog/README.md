# Trailgrep blog research and drafts

The [keyword export](../SEO.md) lists 99 phrases. This folder maps each to one of 18 original drafts. Each research note includes the exact searches, a shortlist of five articles per phrase, an editorial angle and a product reference. The drafts live outside the published documentation site.

## Start with these three

1. [What is SIEM?](articles/what-is-siem.md) answers the largest cluster in plain language and gives readers a concrete investigation to try. The first eleven rows of the export are close variants in the same 50,000 bucket. Adding their volumes would overstate the audience.
2. [Can your AWS SIEM account for an S3 download?](articles/aws-siem-cloudtrail.md) lets readers check an observable result in fictional data without provisioning a cloud account.
3. [How to choose a SIEM](articles/choosing-a-siem.md) gives evaluators an answer key and a way to disqualify a fast but incomplete search.

Next, publish the logging and alert guides together so readers can check collection before tuning a rule. Link the platform-specific guides from the relevant source documentation after review. Keep the privileged-access and email pieces secondary. Their audiences often want controls beyond log search.

## Guides and source notes

| Draft | Keywords | Research |
| --- | ---: | --- |
| [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) | 18 | [Sources and angle](research/what-is-siem.md) |
| [Where does a cloud SIEM keep your logs?](articles/cloud-siem-architecture.md) | 8 | [Sources and angle](research/cloud-siem-architecture.md) |
| [How to choose a SIEM with a one-hour trial](articles/choosing-a-siem.md) | 7 | [Sources and angle](research/choosing-a-siem.md) |
| [A quiet SIEM dashboard can mean two different things](articles/siem-logging.md) | 3 | [Sources and angle](research/siem-logging.md) |
| [When is a SIEM search ready to become an alert?](articles/siem-detection-engineering.md) | 2 | [Sources and angle](research/siem-detection-engineering.md) |
| [Who answers the page when you buy a managed SIEM?](articles/managed-siem-and-soc.md) | 7 | [Sources and angle](research/managed-siem-and-soc.md) |
| [A Microsoft Sentinel evaluation starts with one Entra sign-in](articles/microsoft-sentinel-and-azure.md) | 5 | [Sources and angle](research/microsoft-sentinel-and-azure.md) |
| [Can your AWS SIEM account for an S3 download?](articles/aws-siem-cloudtrail.md) | 2 | [Sources and angle](research/aws-siem-cloudtrail.md) |
| [Checking Google SecOps coverage with one service-account key event](articles/google-secops-audit.md) | 2 | [Sources and angle](research/google-secops-audit.md) |
| [Moving a Splunk search without changing the answer](articles/splunk-search-migration.md) | 3 | [Sources and angle](research/splunk-search-migration.md) |
| [An open-source SIEM lab should last past installation day](articles/open-source-siem-lab.md) | 7 | [Sources and angle](research/open-source-siem-lab.md) |
| [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) | 10 | [Sources and angle](research/siem-migration-reconciliation.md) |
| [A practical test for next-generation SIEM claims](articles/next-gen-siem.md) | 9 | [Sources and angle](research/next-gen-siem.md) |
| [Which logs can security and observability safely share?](articles/security-and-observability.md) | 7 | [Sources and angle](research/security-and-observability.md) |
| [Connecting a CyberArk approval to a privileged action](articles/privileged-access-audit.md) | 1 | [Sources and angle](research/privileged-access-audit.md) |
| [After an INKY warning, did anyone use the account?](articles/email-investigation.md) | 1 | [Sources and angle](research/email-investigation.md) |
| [How to use a SIEM Magic Quadrant in a buying decision](articles/siem-magic-quadrant.md) | 6 | [Sources and angle](research/siem-magic-quadrant.md) |
| [Investigating one outbound destination with network logs](articles/network-siem-investigation.md) | 1 | [Sources and angle](research/network-siem-investigation.md) |

## Research method and limits

Research was collected on 29 December 2026 from public search results. The source list came from the public main branch at `9a14bc1`. The original export covers December 2025 through November 2026 and reports approximate monthly buckets. Spelling variants can reach the same readers.

- Ran five different searches for each exact phrase, giving 495 primary searches. The notes also list 67 supplemental searches that returned candidates. Query numbers are local to each phrase. Candidate counts are the number of extracted search results after initial filtering, before topic screening or deduplication.
- Selected 495 references across 304 distinct URLs. Preference went to topic relevance, explanatory and practical articles, early or repeated appearances and a mix of publishers. A page can serve more than one related phrase. Each selection comes from that phrase’s own searches.
- “Top five” means an editorial shortlist. Search results vary by engine, region and date. No traffic measurements or fixed Google positions are asserted. Some entries are vendor articles, technical guides, industry commentary or specialist publications. Titles and excerpts were screened and representative articles were opened. The full set was not read end to end or independently verified for current availability.
- Use the source lists to study structure and reader questions. Vendor claims, named comparisons and positioning need an independent check before publication. No article asserts an analyst endorsement, a vendor partnership or a connection to an external product solely because the keyword mentions it.

## Reproducing the examples

The local check used the in-process Trailgrep demo server with 3,000 requested events and a 14-day window. The seeded workspace reported 3,114 events. In that run the backup query found 48 calls and 16,950,418,135 reported bytes. The flow query returned 12 records and 1,726,596 bytes. The repository query counted 28 distinct repositories for one actor. Data volume, seed and time window can change these counts.

For an interactive run, follow [the local quick start](../site/getting-started/local-quick-start.md), load [the demo](../site/getting-started/demo-data.md) and select the last 14 days. The SPL translation command was also run locally. The Entra and Google Cloud audit examples come from the linked source guides. They need separate exports and have not been tested on live cloud accounts.

## Keyword map

| # | Original phrase | Monthly bucket | Draft |
| ---: | --- | ---: | --- |
| 1 | [security incident and event management](research/what-is-siem.md#security-incident-and-event-management) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 2 | [security incident and event management siem](research/what-is-siem.md#security-incident-and-event-management-siem) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 3 | [security incident event management](research/what-is-siem.md#security-incident-event-management) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 4 | [security information and event management](research/what-is-siem.md#security-information-and-event-management) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 5 | [security information event management](research/what-is-siem.md#security-information-event-management) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 6 | [security information event management siem](research/what-is-siem.md#security-information-event-management-siem) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 7 | [siem](research/what-is-siem.md#siem) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 8 | [siem it](research/what-is-siem.md#siem-it) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 9 | [siem security](research/what-is-siem.md#siem-security) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 10 | [siem security incident event management](research/what-is-siem.md#siem-security-incident-event-management) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 11 | [siem security information and event management](research/what-is-siem.md#siem-security-information-and-event-management) | 50,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 12 | [microsoft sentinel siem](research/microsoft-sentinel-and-azure.md#microsoft-sentinel-siem) | 5,000 | [A Microsoft Sentinel evaluation starts with one Entra sign-in](articles/microsoft-sentinel-and-azure.md) |
| 13 | [pam cyberark](research/privileged-access-audit.md#pam-cyberark) | 5,000 | [Connecting a CyberArk approval to a privileged action](articles/privileged-access-audit.md) |
| 14 | [security information and event management siem solutions](research/choosing-a-siem.md#security-information-and-event-management-siem-solutions) | 5,000 | [How to choose a SIEM with a one-hour trial](articles/choosing-a-siem.md) |
| 15 | [security information and event management siem system](research/cloud-siem-architecture.md#security-information-and-event-management-siem-system) | 5,000 | [Where does a cloud SIEM keep your logs?](articles/cloud-siem-architecture.md) |
| 16 | [security information and event management system](research/cloud-siem-architecture.md#security-information-and-event-management-system) | 5,000 | [Where does a cloud SIEM keep your logs?](articles/cloud-siem-architecture.md) |
| 17 | [siem cyber security](research/what-is-siem.md#siem-cyber-security) | 5,000 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 18 | [siem event](research/siem-logging.md#siem-event) | 5,000 | [A quiet SIEM dashboard can mean two different things](articles/siem-logging.md) |
| 19 | [siem management](research/cloud-siem-architecture.md#siem-management) | 5,000 | [Where does a cloud SIEM keep your logs?](articles/cloud-siem-architecture.md) |
| 20 | [siem system](research/cloud-siem-architecture.md#siem-system) | 5,000 | [Where does a cloud SIEM keep your logs?](articles/cloud-siem-architecture.md) |
| 21 | [siem tool](research/choosing-a-siem.md#siem-tool) | 5,000 | [How to choose a SIEM with a one-hour trial](articles/choosing-a-siem.md) |
| 22 | [splunk siem](research/splunk-search-migration.md#splunk-siem) | 5,000 | [Moving a Splunk search without changing the answer](articles/splunk-search-migration.md) |
| 23 | [wazuh siem](research/open-source-siem-lab.md#wazuh-siem) | 5,000 | [An open-source SIEM lab should last past installation day](articles/open-source-siem-lab.md) |
| 24 | [alienvault ossim](research/open-source-siem-lab.md#alienvault-ossim) | 500 | [An open-source SIEM lab should last past installation day](articles/open-source-siem-lab.md) |
| 25 | [arctic wolf siem](research/managed-siem-and-soc.md#arctic-wolf-siem) | 500 | [Who answers the page when you buy a managed SIEM?](articles/managed-siem-and-soc.md) |
| 26 | [aws siem](research/aws-siem-cloudtrail.md#aws-siem) | 500 | [Can your AWS SIEM account for an S3 download?](articles/aws-siem-cloudtrail.md) |
| 27 | [azure siem](research/microsoft-sentinel-and-azure.md#azure-siem) | 500 | [A Microsoft Sentinel evaluation starts with one Entra sign-in](articles/microsoft-sentinel-and-azure.md) |
| 28 | [best siem tool](research/choosing-a-siem.md#best-siem-tool) | 500 | [How to choose a SIEM with a one-hour trial](articles/choosing-a-siem.md) |
| 29 | [blumira siem](research/managed-siem-and-soc.md#blumira-siem) | 500 | [Who answers the page when you buy a managed SIEM?](articles/managed-siem-and-soc.md) |
| 30 | [chronicle siem](research/google-secops-audit.md#chronicle-siem) | 500 | [Checking Google SecOps coverage with one service-account key event](articles/google-secops-audit.md) |
| 31 | [cloud based siem](research/cloud-siem-architecture.md#cloud-based-siem) | 500 | [Where does a cloud SIEM keep your logs?](articles/cloud-siem-architecture.md) |
| 32 | [cloud native siem](research/cloud-siem-architecture.md#cloud-native-siem) | 500 | [Where does a cloud SIEM keep your logs?](articles/cloud-siem-architecture.md) |
| 33 | [cloud siem](research/cloud-siem-architecture.md#cloud-siem) | 500 | [Where does a cloud SIEM keep your logs?](articles/cloud-siem-architecture.md) |
| 34 | [connectwise siem](research/managed-siem-and-soc.md#connectwise-siem) | 500 | [Who answers the page when you buy a managed SIEM?](articles/managed-siem-and-soc.md) |
| 35 | [crowdstrike siem](research/next-gen-siem.md#crowdstrike-siem) | 500 | [A practical test for next-generation SIEM claims](articles/next-gen-siem.md) |
| 36 | [cyber siem](research/what-is-siem.md#cyber-siem) | 500 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 37 | [data dog siem](research/security-and-observability.md#data-dog-siem) | 500 | [Which logs can security and observability safely share?](articles/security-and-observability.md) |
| 38 | [datadog cloud siem](research/security-and-observability.md#datadog-cloud-siem) | 500 | [Which logs can security and observability safely share?](articles/security-and-observability.md) |
| 39 | [datadog siem](research/security-and-observability.md#datadog-siem) | 500 | [Which logs can security and observability safely share?](articles/security-and-observability.md) |
| 40 | [elastic security siem](research/open-source-siem-lab.md#elastic-security-siem) | 500 | [An open-source SIEM lab should last past installation day](articles/open-source-siem-lab.md) |
| 41 | [elastic siem](research/open-source-siem-lab.md#elastic-siem) | 500 | [An open-source SIEM lab should last past installation day](articles/open-source-siem-lab.md) |
| 42 | [exabeam siem](research/siem-migration-reconciliation.md#exabeam-siem) | 500 | [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) |
| 43 | [forti siem](research/siem-migration-reconciliation.md#forti-siem) | 500 | [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) |
| 44 | [gartner magic quadrant for security information and event management](research/siem-magic-quadrant.md#gartner-magic-quadrant-for-security-information-and-event-management) | 500 | [How to use a SIEM Magic Quadrant in a buying decision](articles/siem-magic-quadrant.md) |
| 45 | [gartner magic quadrant siem](research/siem-magic-quadrant.md#gartner-magic-quadrant-siem) | 500 | [How to use a SIEM Magic Quadrant in a buying decision](articles/siem-magic-quadrant.md) |
| 46 | [gartner mq siem](research/siem-magic-quadrant.md#gartner-mq-siem) | 500 | [How to use a SIEM Magic Quadrant in a buying decision](articles/siem-magic-quadrant.md) |
| 47 | [gartner siem quadrant](research/siem-magic-quadrant.md#gartner-siem-quadrant) | 500 | [How to use a SIEM Magic Quadrant in a buying decision](articles/siem-magic-quadrant.md) |
| 48 | [google siem](research/google-secops-audit.md#google-siem) | 500 | [Checking Google SecOps coverage with one service-account key event](articles/google-secops-audit.md) |
| 49 | [graylog siem](research/open-source-siem-lab.md#graylog-siem) | 500 | [An open-source SIEM lab should last past installation day](articles/open-source-siem-lab.md) |
| 50 | [ibm qradar](research/siem-migration-reconciliation.md#ibm-qradar) | 500 | [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) |
| 51 | [ibm qradar siem](research/siem-migration-reconciliation.md#ibm-qradar-siem) | 500 | [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) |
| 52 | [inky email security](research/email-investigation.md#inky-email-security) | 500 | [After an INKY warning, did anyone use the account?](articles/email-investigation.md) |
| 53 | [logrhythm siem](research/siem-migration-reconciliation.md#logrhythm-siem) | 500 | [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) |
| 54 | [magic quadrant for security information and event management](research/siem-magic-quadrant.md#magic-quadrant-for-security-information-and-event-management) | 500 | [How to use a SIEM Magic Quadrant in a buying decision](articles/siem-magic-quadrant.md) |
| 55 | [manage engine log360](research/siem-migration-reconciliation.md#manage-engine-log360) | 500 | [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) |
| 56 | [managed siem](research/managed-siem-and-soc.md#managed-siem) | 500 | [Who answers the page when you buy a managed SIEM?](articles/managed-siem-and-soc.md) |
| 57 | [manageengine log360](research/siem-migration-reconciliation.md#manageengine-log360) | 500 | [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) |
| 58 | [microsoft siem](research/microsoft-sentinel-and-azure.md#microsoft-siem) | 500 | [A Microsoft Sentinel evaluation starts with one Entra sign-in](articles/microsoft-sentinel-and-azure.md) |
| 59 | [next gen siem](research/next-gen-siem.md#next-gen-siem) | 500 | [A practical test for next-generation SIEM claims](articles/next-gen-siem.md) |
| 60 | [ng siem](research/next-gen-siem.md#ng-siem) | 500 | [A practical test for next-generation SIEM claims](articles/next-gen-siem.md) |
| 61 | [palo alto networks siem](research/next-gen-siem.md#palo-alto-networks-siem) | 500 | [A practical test for next-generation SIEM claims](articles/next-gen-siem.md) |
| 62 | [palo alto siem](research/next-gen-siem.md#palo-alto-siem) | 500 | [A practical test for next-generation SIEM claims](articles/next-gen-siem.md) |
| 63 | [panther siem](research/next-gen-siem.md#panther-siem) | 500 | [A practical test for next-generation SIEM claims](articles/next-gen-siem.md) |
| 64 | [prelude siem](research/open-source-siem-lab.md#prelude-siem) | 500 | [An open-source SIEM lab should last past installation day](articles/open-source-siem-lab.md) |
| 65 | [qradar siem](research/siem-migration-reconciliation.md#qradar-siem) | 500 | [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) |
| 66 | [rapid7 siem](research/security-and-observability.md#rapid7-siem) | 500 | [Which logs can security and observability safely share?](articles/security-and-observability.md) |
| 67 | [security event manager](research/siem-migration-reconciliation.md#security-event-manager) | 500 | [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) |
| 68 | [security information management](research/what-is-siem.md#security-information-management) | 500 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 69 | [sentinel siem](research/microsoft-sentinel-and-azure.md#sentinel-siem) | 500 | [A Microsoft Sentinel evaluation starts with one Entra sign-in](articles/microsoft-sentinel-and-azure.md) |
| 70 | [sentinelone siem](research/next-gen-siem.md#sentinelone-siem) | 500 | [A practical test for next-generation SIEM claims](articles/next-gen-siem.md) |
| 71 | [siem alert](research/siem-detection-engineering.md#siem-alert) | 500 | [When is a SIEM search ready to become an alert?](articles/siem-detection-engineering.md) |
| 72 | [siem cyber](research/what-is-siem.md#siem-cyber) | 500 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 73 | [siem elastic](research/open-source-siem-lab.md#siem-elastic) | 500 | [An open-source SIEM lab should last past installation day](articles/open-source-siem-lab.md) |
| 74 | [siem engineering](research/siem-detection-engineering.md#siem-engineering) | 500 | [When is a SIEM search ready to become an alert?](articles/siem-detection-engineering.md) |
| 75 | [siem in aws](research/aws-siem-cloudtrail.md#siem-in-aws) | 500 | [Can your AWS SIEM account for an S3 download?](articles/aws-siem-cloudtrail.md) |
| 76 | [siem in azure](research/microsoft-sentinel-and-azure.md#siem-in-azure) | 500 | [A Microsoft Sentinel evaluation starts with one Entra sign-in](articles/microsoft-sentinel-and-azure.md) |
| 77 | [siem in cyber security](research/what-is-siem.md#siem-in-cyber-security) | 500 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 78 | [siem logging](research/siem-logging.md#siem-logging) | 500 | [A quiet SIEM dashboard can mean two different things](articles/siem-logging.md) |
| 79 | [siem magic quadrant](research/siem-magic-quadrant.md#siem-magic-quadrant) | 500 | [How to use a SIEM Magic Quadrant in a buying decision](articles/siem-magic-quadrant.md) |
| 80 | [siem monitoring](research/siem-logging.md#siem-monitoring) | 500 | [A quiet SIEM dashboard can mean two different things](articles/siem-logging.md) |
| 81 | [siem network](research/network-siem-investigation.md#siem-network) | 500 | [Investigating one outbound destination with network logs](articles/network-siem-investigation.md) |
| 82 | [siem platform](research/choosing-a-siem.md#siem-platform) | 500 | [How to choose a SIEM with a one-hour trial](articles/choosing-a-siem.md) |
| 83 | [siem products](research/choosing-a-siem.md#siem-products) | 500 | [How to choose a SIEM with a one-hour trial](articles/choosing-a-siem.md) |
| 84 | [siem provider](research/managed-siem-and-soc.md#siem-provider) | 500 | [Who answers the page when you buy a managed SIEM?](articles/managed-siem-and-soc.md) |
| 85 | [siem rapid7](research/security-and-observability.md#siem-rapid7) | 500 | [Which logs can security and observability safely share?](articles/security-and-observability.md) |
| 86 | [siem server](research/cloud-siem-architecture.md#siem-server) | 500 | [Where does a cloud SIEM keep your logs?](articles/cloud-siem-architecture.md) |
| 87 | [siem soc](research/managed-siem-and-soc.md#siem-soc) | 500 | [Who answers the page when you buy a managed SIEM?](articles/managed-siem-and-soc.md) |
| 88 | [siem solutions](research/choosing-a-siem.md#siem-solutions) | 500 | [How to choose a SIEM with a one-hour trial](articles/choosing-a-siem.md) |
| 89 | [siem sophos](research/next-gen-siem.md#siem-sophos) | 500 | [A practical test for next-generation SIEM claims](articles/next-gen-siem.md) |
| 90 | [siem stand for](research/what-is-siem.md#siem-stand-for) | 500 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 91 | [siem sumo logic](research/security-and-observability.md#siem-sumo-logic) | 500 | [Which logs can security and observability safely share?](articles/security-and-observability.md) |
| 92 | [siem technology](research/what-is-siem.md#siem-technology) | 500 | [What is SIEM? Follow one sign-in from event to investigation](articles/what-is-siem.md) |
| 93 | [siem vendors](research/choosing-a-siem.md#siem-vendors) | 500 | [How to choose a SIEM with a one-hour trial](articles/choosing-a-siem.md) |
| 94 | [soc and siem](research/managed-siem-and-soc.md#soc-and-siem) | 500 | [Who answers the page when you buy a managed SIEM?](articles/managed-siem-and-soc.md) |
| 95 | [solarwinds siem](research/siem-migration-reconciliation.md#solarwinds-siem) | 500 | [How to reconcile two SIEMs before switching off the old one](articles/siem-migration-reconciliation.md) |
| 96 | [sophos siem](research/next-gen-siem.md#sophos-siem) | 500 | [A practical test for next-generation SIEM claims](articles/next-gen-siem.md) |
| 97 | [splunk es](research/splunk-search-migration.md#splunk-es) | 500 | [Moving a Splunk search without changing the answer](articles/splunk-search-migration.md) |
| 98 | [splunk siem tool](research/splunk-search-migration.md#splunk-siem-tool) | 500 | [Moving a Splunk search without changing the answer](articles/splunk-search-migration.md) |
| 99 | [sumo logic siem](research/security-and-observability.md#sumo-logic-siem) | 500 | [Which logs can security and observability safely share?](articles/security-and-observability.md) |
