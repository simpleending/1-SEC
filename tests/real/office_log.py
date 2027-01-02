"""OFFICE-LOG: records of the Microsoft 365 audit log in a file.

The records have the documented form of the Management Activity API and of an
export of Search-UnifiedAuditLog. No tenant was used, so this shows what the
engine does with such a file, not what Microsoft sends.
"""
import json
import os
import tempfile
import uuid

from lib import Engine, check, run_row, wait

ROW = "OFFICE-LOG"
ANNA = "anna@corp.example"


def record(workload, kind, operation, by=ANNA, **more):
    return {"CreationTime": "2026-12-30T09:15:00", "Id": str(uuid.uuid4()), "Operation": operation, "OrganizationId": "0f0f0f0f-0000-4000-8000-000000000001",
            "RecordType": kind, "ResultStatus": "Success", "UserKey": by, "UserType": 2, "Version": 1, "Workload": workload, "UserId": by,
            "ClientIP": "[2001:db8::7]:4711", **more}


def exchange(operation, by=ANNA, **parameters):
    return record("Exchange", 1, operation, by, ObjectId="", Parameters=[{"Name": name, "Value": value} for name, value in parameters.items()])


LOUD = {
    "hides warnings": (exchange("New-InboxRule", Name=".", SubjectOrBodyContainsWords="invoice;payment;hacked", MoveToFolder="RSS Feeds", MarkAsRead="True"), ("mailbox_rule", "HIGH")),
    "hides all mail": (exchange("New-InboxRule", "ben@corp.example", Name="..", DeleteMessage="True"), ("mailbox_rule", "HIGH")),
    "forwards": (exchange("New-InboxRule", "cleo@corp.example", Name="copy", ForwardTo="cleo <drop@mail.example.net>"), ("mailbox_rule", "MEDIUM")),
    "mailbox forwards": (exchange("Set-Mailbox", "admin@corp.example", Identity="dora@corp.example", ForwardingSmtpAddress="smtp:drop2@mail.example.net", DeliverToMailboxAndForward="True"), ("mailbox_rule", "MEDIUM")),
    "right to a mailbox": (exchange("Add-MailboxPermission", "admin@corp.example", Identity="boss@corp.example", User="eve@corp.example", AccessRights="FullAccess"), ("mailbox_right", "LOW")),
    "own right": (exchange("Add-MailboxPermission", "admin@corp.example", Identity="cfo@corp.example", User="admin@corp.example", AccessRights="FullAccess"), ("mailbox_right", "MEDIUM")),
    "open link": (record("OneDrive", 14, "AnonymousLinkCreated", "finn@corp.example", ObjectId="https://corp.sharepoint.example/prices.xlsx"), ("open_link", "LOW")),
}
QUIET = {
    "sorts a newsletter": exchange("New-InboxRule", "gina@corp.example", Name="news", From="news@shop.example", MoveToFolder="Reading"),
    "forwards inside": exchange("New-InboxRule", "hugo@corp.example", Name="team", ForwardTo="anna@corp.example"),
    "another setting": exchange("Set-Mailbox", "admin@corp.example", Identity="ivan@corp.example", AuditEnabled="True"),
    "new mailbox": exchange("Add-MailboxPermission", "NT AUTHORITY\\SYSTEM (w3wp)", Identity="new", User="NT AUTHORITY\\SELF", AccessRights="FullAccess"),
    "refused": {**exchange("New-InboxRule", "jana@corp.example", Name="x", DeleteMessage="True"), "ResultStatus": "Failed"},
    "link for the company": record("SharePoint", 14, "CompanyLinkCreated", "kira@corp.example", ObjectId="https://corp.sharepoint.example/plan.docx"),
    "file read": record("SharePoint", 6, "FileAccessed", "lars@corp.example", ObjectId="https://corp.sharepoint.example/plan.docx"),
}


def main():
    folder = tempfile.mkdtemp(prefix="office-")
    os.mkdir(folder + "/in")
    engine = Engine({"identity_monitor": {}}, folder=folder, extra={"collectors": {"enabled": True, "state_dir": folder + "/state", "sources": [
        {"type": "json", "log_path": folder + "/in/*.json", "whole_files": True, "tag": "office"}]}})
    with engine:
        rows = [r for r, _ in LOUD.values()] + list(QUIET.values())
        half = len(rows) // 2
        for name, body in {"api": rows[:half], "export": [{"RecordType": "ExchangeAdmin", "UserIds": r["UserId"], "Operations": r["Operation"], "AuditData": json.dumps(r)} for r in rows[half:]]}.items():
            with open(f"{folder}/{name}", "w", encoding="utf-8-sig" if name == "export" else "utf-8") as f:  # PowerShell writes a mark first
                json.dump(body, f)
            os.rename(f"{folder}/{name}", f"{folder}/in/{name}.json")
        def found():
            return [a for a in engine.alerts("identity_monitor")]
        wait(lambda: len(found()) >= len(LOUD), 60)
        wait(lambda: False, 5)
        for what, (row, want) in LOUD.items():
            about = [(a["type"], a["severity"]) for a in found() if (row.get("Parameters") or [{}])[0].get("Value", "-") in json.dumps(a) and row["UserId"] in json.dumps(a)] \
                if row["Operation"] not in ("New-InboxRule", "AnonymousLinkCreated") else [(a["type"], a["severity"]) for a in found() if row["UserId"] in json.dumps(a)]
            check(f"{ROW} {what}", about == [want], f"{row['Operation']}: {about}, wanted {want}")
        check(f"{ROW} number", len(found()) == len(LOUD), f"{len(rows)} records, {len(QUIET)} of them ordinary: {sorted((a['type'], a['severity']) for a in found())}")
        check(f"{ROW} watches only", all(a.get("observation_only") for a in found()), "every alert is for watching only")


run_row(ROW, main)
