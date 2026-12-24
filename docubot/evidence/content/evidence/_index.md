---
title: "Microsoft Graph API Security v2: evidence"
weight: 1
---

The Graph Security connector ingests security alerts. The acknowledge and
investigate playbook processed one migrated alert, with the sourceId keeping
its `graphsec-` prefix.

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

The Acknowledge and Investigate Graph Security Alert run, FINISHED, from the
executed logs.

<!-- step: ev01-04-usecase-run -->
![graph-04-usecase-run](graph-04-usecase-run.png?height=600px)
