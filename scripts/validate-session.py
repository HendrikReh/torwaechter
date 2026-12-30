"""Summarize one explicitly selected existing recording. No network activity."""
import argparse
import json
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("session")
parser.add_argument("--version",required=True,help="Version of the app under test")
parser.add_argument("--db",required=True)
parser.add_argument("--cli",default="target/debug/torwaechter")
args = parser.parse_args()
report = json.loads(subprocess.check_output([args.cli, "--db", args.db, "audit", "--session", args.session]))
beacons = [f for f in report["findings"] if f["category"] == "fingerprinting"]
print(json.dumps(dict(application_version=args.version, session=args.session,
    records=report["records"],coverage=report["coverage"], omitted=report["omitted"],
    observed=sorted({f["inference"] for f in report["findings"]}),
    fingerprints=[dict(missing=f["missing_fields"],additional=f["additional_fields"]) for f in beacons],
    conclusion="observed" if beacons else "no matching evidence in sample"),indent=2))
