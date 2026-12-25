---
title: "Microsoft Graph API Security v2: evidence"
weight: 1
---

The Graph Security connector ingests security alerts, and each alert's source ID
keeps the `graphsec-` prefix. The acknowledge and investigate playbook works on
them. The Microsoft lab behind this page has closed, so no playbook run is
shown.

The connector's Configurations tab with the lab configuration selected.

<!-- step: ev01-01-configuration -->
![graph-01-configuration](graph-01-configuration.png?height=600px)

The Data Ingestion row with the wizard link and the schedule state.

<!-- step: ev01-02-ingestion -->
![graph-02-ingestion](graph-02-ingestion.png?height=600px)

The migrated security alert as a FortiSOAR alert, with source ID
`graphsec-da7a77bec7-4bd5-474d-8f8d-62d38cf47edb_1`.

<!-- step: ev01-03-ingested-alert -->
![graph-03-ingested-alert](graph-03-ingested-alert.png?height=600px)
