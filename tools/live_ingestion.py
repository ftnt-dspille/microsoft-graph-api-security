#!/usr/bin/env python3
"""Live proof for the Data Ingestion Wizard collection: Graph security alerts become FortiSOAR alerts.

Runs the wizard's own ingest path on one box (trigger_ingestion, the Trigger Ingestion Now button) and checks
the outcome against Graph itself and against the alerts module:

  C1 first pull       every alert in the window becomes one FortiSOAR alert keyed on its sourceId, and the
                      last-pull-time watermark advances
  C2 re-pull          nothing new: no new alert records, no duplicates, the watermark still advances
  C3 in-place update  a changed vendor status (update_security_alert) reaches the same alert record: the
                      alert status follows the vendor Graph lifecycle (status is in __fieldsToUpdate,
                      docs/field-mapping.md), the description carries the new vendor status, and the
                      analyst's own alert STATE is left alone; the source status is restored and re-read
                      afterwards
  C4 mapping preview  the Data Mapping preview (env_setup) runs Return Sample and writes no alerts and does
                      not move the watermark

Expected alerts are read from Graph with the connector's own get_security_alerts operation over the same window
the playbook reads. Nothing is printed except counts, ids already in the lab seed, statuses and timestamps. The
schedule is never enabled here.

Environment (read at run time, never printed):
  PYFSR_INSTANCE        pyfsr instance alias of the FortiSOAR box (required)
  LIVE_CONFIG           connector configuration name (default "M365 Lab")
  LIVE_INGEST_EVIDENCE  local evidence file (default scratch/ingestion-evidence.json, gitignored)

Run through make: make ingestion INSTANCE=<alias> LIVE_ENV=<envrun file>
Pass --c3c4 to run only C3 and C4 (after C1 and C2 have passed on the same box).
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SEED = REPO / "scratch" / "seed.json"
EVIDENCE = Path(os.environ.get("LIVE_INGEST_EVIDENCE") or REPO / "scratch" / "ingestion-evidence.json")

CONNECTOR = "microsoft-graph-api-security-v2"
LABEL = "Microsoft Graph API Security v2"
OK_RUN = {"Succeeded", "finished"}
MACRO_STEM = "MicrosoftGraphAPISecurityv2LastPullTime_"
BACKFILL_DAYS = 7
WAIT_S = 900
# The vendor status values alerts_v2 reports, with the labels update_security_alert takes.
SOURCE_LABEL = {"new": "New", "inProgress": "In Progress", "resolved": "Resolved"}
# The spec's source_id_prefix (playbooks/ingestion_spec.py): alert sourceIds are
# "graphsec-<graph alert id>", so every window/C2/C3 lookup joins on the prefixed key
# while the connector's own Graph calls keep the bare alert id.
SOURCE_ID_PREFIX = "graphsec-"
# The spec's status_map: the vendor Graph lifecycle drives the alert status on every
# re-pull (status is in __fieldsToUpdate, docs/field-mapping.md); the analyst's own
# STATE is the create-only field a re-read must not reset.
SOURCE_STATUS_TO_ALERT = {"New": "Open", "In Progress": "Investigating", "Resolved": "Closed"}


def _now_stamp(shift_days: int = 0) -> str:
    t = datetime.now(timezone.utc) + timedelta(days=shift_days)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _rec_id(row: dict) -> str:
    return row.get("uuid") or str(row.get("@id", "")).rsplit("/", 1)[-1]


class Harness:
    def __init__(self, client, config: str):
        self.c = client
        self.config = config
        self.version = self.c.connectors.resolve_version(CONNECTOR)
        status = self.c.connectors.ingestion_status(CONNECTOR, config=self.config, live_schedule=True)
        if not status.configured:
            raise SystemExit("ingestion is not set up for this configuration: run make ingestion-setup first")
        self.status = status
        self.macro = MACRO_STEM + status.playbooks.fetch.uuid.replace("-", "_")
        self.evidence: dict = {"connector": CONNECTOR, "version": self.version, "config": self.config,
                               "schedule_enabled_before": status.schedule_enabled,
                               "started": _now_stamp(), "checks": [], "runs": []}

    # --- reads ---------------------------------------------------------------------------------
    def graph(self, op: str, **params):
        out = self.c.connectors.execute(CONNECTOR, op, version=self.version, config=self.config, params=params)
        status = str(getattr(out, "status", None) or "Success").lower()
        if status != "success":
            raise SystemExit(f"{op} refused: {getattr(out, 'message', None) or status}")
        return getattr(out, "data", out)

    def alerts_since(self, stamp: str | None) -> dict[str, str]:
        """sourceId -> lastUpdateDateTime for every Graph alert the playbook's window reads."""
        params = {"getAllRecords": True}
        if stamp:
            params["filter"] = f"lastUpdateDateTime ge {stamp}"
        rows = self.graph("get_security_alerts", **params).get("value") or []
        return {str(r["id"]): r.get("lastUpdateDateTime") for r in rows}

    def watermark(self) -> str | None:
        try:
            return self.c.wf_tools.dynamic_variable(self.macro)
        except Exception:  # noqa: BLE001 - a missing variable is the cold-start state
            return None

    def alerts(self) -> list[dict]:
        """Every alert this connector's wizard writes (source = the connector label)."""
        resp = self.c.get("/api/3/alerts", params={"source": LABEL, "$limit": 1000})
        total = int(resp.get("hydra:totalItems") or 0)
        members = resp.get("hydra:member") or []
        if total > len(members):
            raise SystemExit(f"more than {len(members)} alerts from {LABEL}: raise the page size in the harness")
        return [a for a in members if a.get("source") == LABEL]

    @staticmethod
    def by_source_id(alerts: list[dict]) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for a in alerts:
            out.setdefault(str(a.get("sourceId")), []).append(a)
        return out

    # --- writes that the checks perform --------------------------------------------------------
    def trigger_and_wait(self, label: str) -> dict:
        started = time.time()
        task = self.c.connectors.trigger_ingestion(CONNECTOR, config=self.config)
        task_id = task.get("task_id") if isinstance(task, dict) else getattr(task, "task_id", None)
        node = self.c.playbooks.wait_for_task(task_id, timeout=WAIT_S, poll_interval=5)
        rec = {"label": label, "task_id": task_id, "status": getattr(node, "status", None),
               "seconds": round(time.time() - started, 1)}
        self.evidence["runs"].append(rec)
        return rec

    def check(self, name: str, ok: bool, **detail) -> None:
        row = {"check": name, "ok": bool(ok), **detail}
        self.evidence["checks"].append(row)
        print(("PASS " if ok else "FAIL ") + name + " " + json.dumps(detail, default=str, sort_keys=True))

    def finish(self) -> int:
        self.evidence["finished"] = _now_stamp()
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE.write_text(json.dumps(self.evidence, indent=2, default=str))
        failed = [c["check"] for c in self.evidence["checks"] if not c["ok"]]
        print(f"evidence: {EVIDENCE}")
        return 1 if failed else 0

    # --- the four checks -----------------------------------------------------------------------
    def run(self) -> int:
        self.check_setup()
        if "--c3c4" in sys.argv:
            self.check_in_place(self.by_source_id(self.alerts()))
            self.check_preview()
            return self.finish()

        before = self.alerts()
        base_ids = {str(a["sourceId"]) for a in before if a.get("sourceId")}
        wm0 = self.watermark()
        window1 = wm0 or _now_stamp(shift_days=-BACKFILL_DAYS)
        expected1 = set(self.alerts_since(window1))
        ids_expected = {f"{SOURCE_ID_PREFIX}{i}" for i in expected1}

        # C1
        r1 = self.trigger_and_wait("pull")
        after1 = self.alerts()
        by1 = self.by_source_id(after1)
        new1 = set(by1) - base_ids
        dups1 = sum(1 for v in by1.values() if len(v) > 1)
        wm1 = self.watermark()
        self.check("C1 pull creates one alert per Graph alert in the window",
                   r1["status"] in OK_RUN and ids_expected <= set(by1) and dups1 == 0
                   and len(new1) == len(ids_expected - base_ids) and wm1 is not None and (wm0 is None or wm1 > wm0),
                   run=r1["task_id"], run_status=r1["status"], graph_alerts_in_window=len(expected1),
                   alerts_before=len(before), alerts_after=len(after1), alerts_new=len(new1),
                   duplicate_source_ids=dups1, watermark_before=wm0, watermark_after=wm1, window_from=window1)

        # C2 re-pull with nothing new
        n_before2 = len(after1)
        expected2 = set(self.alerts_since(wm1))
        r2 = self.trigger_and_wait("re-pull")
        after2 = self.alerts()
        by2 = self.by_source_id(after2)
        new_graph = {f"{SOURCE_ID_PREFIX}{i}" for i in expected2} - set(by1)
        wm2 = self.watermark()
        self.check("C2 re-pull creates only genuinely new alerts, no duplicates",
                   r2["status"] in OK_RUN and len(after2) - n_before2 == len(new_graph)
                   and sum(1 for v in by2.values() if len(v) > 1) == 0 and wm2 is not None and wm2 > wm1,
                   run=r2["task_id"], run_status=r2["status"], graph_alerts_in_window=len(expected2),
                   alerts_before=n_before2, alerts_after=len(after2), alerts_new=len(after2) - n_before2,
                   expected_new=len(new_graph), watermark_before=wm1, watermark_after=wm2)

        self.check_in_place(by2)
        self.check_preview()
        return self.finish()

    def check_setup(self) -> None:
        st = self.c.connectors.ingestion_status(CONNECTOR, config=self.config, live_schedule=True)
        self.check("preflight: schedule is disabled", st.schedule_enabled is False and st.configured,
                   version=self.version, configured=st.configured, schedule_enabled=st.schedule_enabled)

    def analyst_status(self, avoid: str = "") -> str:
        """A non-default AlertStatus value read from the box (prefers Investigating), never hard-coded.

        ``avoid`` is the value the vendor status mapping is about to write (C3): a differing
        analyst pick keeps the vendor override visible, because a status that merely equals
        the vendor-mapped one cannot prove the refresh happened. When the picklist offers no
        alternative the vendor-mapped value is used anyway and the != test below is vacuous.
        """
        pick = self.c.picklists.get_picklist("AlertStatus")
        values = [i.get("itemValue") for i in (getattr(pick, "picklists", None) or []) if i.get("itemValue")]
        preferred = [v for v in ("Investigating",) if v in values and v != avoid]
        if preferred:
            return preferred[0]
        options = [v for v in values if v != "Open" and v != avoid]
        if options:
            return options[0]
        fallback = [v for v in values if v != "Open"]
        if not fallback:
            raise SystemExit(f"no non-default AlertStatus value on the box: {values}")
        return fallback[0]

    def check_in_place(self, by_id: dict[str, list[dict]]) -> None:
        seed = json.loads(SEED.read_text()) if SEED.exists() else {}
        target = str(seed.get("eicar_alert_id") or "")
        source_id = f"{SOURCE_ID_PREFIX}{target}"
        if not target or source_id not in by_id:
            self.check("C3 in-place update", False, reason="no ingested seed alert to update",
                       seed_key_present=bool(target))
            return
        rec_id = _rec_id(by_id[source_id][0])

        # The vendor baseline decides which way the lifecycle flips, and the analyst pick
        # avoids the value it will map onto the alert, so the refresh stays provable.
        source = self.graph("get_security_alert", alertID=target)
        baseline_raw = source.get("status")
        baseline = SOURCE_LABEL.get(baseline_raw, "In Progress")
        changed = "Resolved" if baseline != "Resolved" else "In Progress"
        changed_raw = {v: k for k, v in SOURCE_LABEL.items()}[changed]
        self.evidence["c3_baseline_status"] = baseline_raw

        analyst = self.analyst_status(avoid=SOURCE_STATUS_TO_ALERT[changed])
        self.c.alerts.update(rec_id, {"status": analyst})
        before = self.c.alerts.get(rec_id, resolve_picklists=True)
        try:
            self.graph("update_security_alert", alertID=target, status=changed)
            # Graph can answer a read before the change has propagated: poll, bounded to six reads.
            for _ in range(6):
                if self.graph("get_security_alert", alertID=target).get("status") == changed_raw:
                    break
                time.sleep(10)
            r3 = self.trigger_and_wait("in-place update")
            same = [a for a in self.alerts() if str(a.get("sourceId")) == source_id]
            cur = self.c.alerts.get(rec_id, resolve_picklists=True)
            desc = cur.get("description") or ""
            # The 2026-12-03 mapping decision (docs/field-mapping.md): the alert status
            # follows the vendor Graph lifecycle (status is in __fieldsToUpdate), the
            # analyst's own STATE is the create-only field a re-read must not reset.
            self.check("C3 in-place update keeps the record, follows the vendor status, keeps the state",
                       r3["status"] in OK_RUN and len(same) == 1 and _rec_id(same[0]) == rec_id
                       and cur.get("status") == SOURCE_STATUS_TO_ALERT[changed]
                       and cur.get("state") == before.get("state")
                       and f"vendor status {changed_raw}" in desc,
                       run=r3["task_id"], run_status=r3["status"], matching_alerts=len(same),
                       record_id_same=bool(same) and _rec_id(same[0]) == rec_id,
                       analyst_status_before=before.get("status"), analyst_status_after=cur.get("status"),
                       state_before=before.get("state"), state_after=cur.get("state"),
                       description_changed=desc != before.get("description"),
                       vendor_status_in_description=f"vendor status {changed_raw}" in desc)
        finally:
            self.graph("update_security_alert", alertID=target, status=baseline)
        # Independent re-read after the restore: the Graph alert must be back at its baseline status.
        reads = []
        for _ in range(6):
            reread = self.graph("get_security_alert", alertID=target).get("status")
            reads.append(reread)
            if reread == baseline_raw:
                break
            time.sleep(10)
        self.check("C3 restore: Graph alert is back at its baseline status", reread == baseline_raw,
                   alert=target, baseline=baseline_raw, reads=reads)

    def check_preview(self) -> None:
        """Data Mapping preview: the ingest playbook fired with request.env_setup (the Sentinel method).

        Reads its own before-state: C3's real ingest run legitimately advances the watermark
        between C2 and C4, so a value captured earlier would blame that move on the preview.
        """
        alerts_before = self.alerts()
        wm_before = self.watermark()
        ing = self.status.playbooks.ingest.uuid
        resp = self.c.post(f"/api/triggers/1/notrigger/{ing}", data={"request": {"env_setup": True}})
        tid = resp.get("task_id") or (resp.get("task_ids") or [None])[0]
        node = self.c.playbooks.wait(tid, timeout=WAIT_S, interval=5)
        tree = self.c.playbooks.run_tree(tid)
        status = getattr(node, "status", None) or getattr(tree, "status", None)
        self.evidence["runs"].append({"label": "mapping preview (env_setup)", "task_id": tid, "status": status})
        steps = {}
        try:
            steps = self.c.playbooks.run_env(str(tree.pk)).steps
        except Exception:  # noqa: BLE001 - step results need debug logging; the step names still come back
            steps = {}
        raw = steps["Return Sample"].result if steps.get("Return Sample") else None
        sample = raw.get("sample") if isinstance(raw, dict) else None
        after = self.alerts()
        wm_after = self.watermark()
        create_status = steps["Create Record"].status if steps.get("Create Record") else "not run"
        sample_ok = isinstance(sample, dict) and bool(sample.get("title") or sample.get("id"))
        self.check("C4 mapping preview returns a sample, skips Create Record, moves nothing",
                   status in OK_RUN and sample_ok and create_status in ("not run", "skipped")
                   and len(after) == len(alerts_before) and wm_after == wm_before,
                   run=tid, run_status=status, sample_returned=sample_ok, create_record_step=create_status,
                   alerts_before=len(alerts_before), alerts_after=len(after),
                   watermark_before=wm_before, watermark_after=wm_after, steps_seen=sorted(steps))


def main() -> int:
    alias = os.environ.get("PYFSR_INSTANCE", "")
    if not alias:
        print("set PYFSR_INSTANCE to the box alias", file=sys.stderr)
        return 2
    from pyfsr.instances import InstanceRegistry

    client = InstanceRegistry.load().client(alias)
    client.timeout = int(os.environ.get("FSR_TIMEOUT", "180"))  # the 30s default times out on a busy box
    return Harness(client, os.environ.get("LIVE_CONFIG", "M365 Lab")).run()


if __name__ == "__main__":
    raise SystemExit(main())
