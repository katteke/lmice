#!/usr/bin/env python3
import json
import os
import runpy
import socket
import subprocess
import sys
import threading
from unittest.mock import MagicMock, patch

relay, work = sys.argv[1:]
path = os.path.join(work, "relay.sock")
listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
listener.bind(path)
listener.listen(4)
listener.settimeout(2)
program = ("import runpy,sys; m=runpy.run_path(sys.argv[1]); "
           "m['main'].__globals__['SOCKET']=sys.argv[2]; m['main']()")
clients = [subprocess.Popen([sys.executable, "-c", program, relay, path],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
           for _ in range(6)]
try:
    # Six idle clients and a notification must not occupy a connection.
    clients[0].stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
    clients[0].stdin.flush()
    listener.settimeout(.3)
    try:
        listener.accept()
        raise AssertionError("idle client opened a socket")
    except TimeoutError:
        pass
    listener.settimeout(2)
    def server():
        for i in range(6):
            conn, _ = listener.accept()
            with conn, conn.makefile("rb") as stream:
                request = json.loads(stream.readline())
                conn.sendall(json.dumps({"jsonrpc": "2.0", "id": request["id"],
                                         "result": {"ok": True}}).encode() + b"\n")
    thread = threading.Thread(target=server)
    thread.start()
    for i, client in enumerate(clients):
        client.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": "ping"}).encode() + b"\n")
        client.stdin.flush()
        assert json.loads(client.stdout.readline())["result"]["ok"]
    thread.join(3)
    assert not thread.is_alive()
    listener.close()
    clients[0].stdin.write(b'{"jsonrpc":"2.0","id":99,"method":"tools/call"}\n')
    clients[0].stdin.flush()
    reply = json.loads(clients[0].stdout.readline())
    assert reply["id"] == 99 and reply["error"]["code"] == -32603
finally:
    listener.close()
    for client in clients:
        client.stdin.close()
        client.wait(timeout=3)
        client.stdout.close()

# Simulate a socket coming back, a lost reply and a bad reply without live services.
respond = runpy.run_path(relay)["respond"]
def exercise(name, action, failures, expected):
    request = json.dumps({"id": 7, "method": "tools/call", "params": {
        "name": name, "arguments": {"action": action} if action else {}}}).encode()
    conn = MagicMock()
    conn.connect.side_effect = [ConnectionRefusedError(), None] if failures == "offline" else None
    good = b'{"id":7,"result":true}\n'
    conn.recv.side_effect = {"offline": [good], "drop": [b"", good],
                             "bad": [b'{"id":8}\n', good], "down": [b"", b""]}[failures]
    with patch("socket.socket") as factory, patch("time.sleep"):
        factory.return_value.__enter__.return_value = conn
        reply = respond(request)
    assert (reply.get("result") is True) == expected, reply
    if failures == "drop" and not expected:
        assert "Delivery uncertain" in reply["error"]["message"]
    assert conn.sendall.call_count == (2 if failures in ("drop", "down") and action == "read" else 1)

exercise("coding_slot", "ask", "offline", True)
exercise("coding_slot", "read", "drop", True)
exercise("coding_slot", "read", "down", False)
exercise("coding_slot", "read", "bad", False)
exercise("coding_slot", "ask", "drop", False)
exercise("start_coding", None, "drop", False)

# Synthetic transcript and files exercise the real verification boundary.
import base64
import copy
import sqlite3
import time
from pathlib import Path

state = Path(work) / "state"
db = state / "agents/main/agent/openclaw-agent.sqlite"
db.parent.mkdir(parents=True)
media_dir = state / "media/inbound"
media_dir.mkdir(parents=True)
with sqlite3.connect(db) as con:
    con.execute("create table transcript_events (message_role text, event_json text, created_at integer)")
event = {"message": {"role": "user", "content": "Send this to slot A", "__openclaw": {"senderId": "gateway-owner",
         "transport": {"clients": [{"id": "openclaw-ios", "mode": "ui"}]},
         "requesterOrigin": {"messageProvider": "webchat", "chatType": "direct", "operatorProfileId": "gateway-owner"},
         "media": []}}}
request = {"id": 9, "method": "tools/call", "params": {"name": "coding_handoff", "arguments": {"slot": "a", "message": " Send this to slot A "}}}

def check_handoff(evt=event, req=request, age=0, accepted=False, image="", drop=False):
    source_ms = int(time.time() * 1000) - age
    with sqlite3.connect(db) as con:
        con.execute("delete from transcript_events")
        if evt is not None:
            con.execute("insert into transcript_events values (?, ?, ?)", ("user", json.dumps(evt), source_ms))
    conn = MagicMock()
    conn.recv.return_value = b"" if drop else b'{"id":9,"result":true}\n'
    with patch.dict(os.environ, {"OPENCLAW_STATE_DIR": str(state)}), patch("socket.socket") as factory, patch("time.sleep"):
        factory.return_value.__enter__.return_value = conn
        result = respond(json.dumps(req).encode())
    if accepted:
        assert conn.sendall.call_count == 1
        sent = json.loads(conn.sendall.call_args.args[0])
        assert sent["params"]["arguments"] == {"slot": "a", "message": req["params"]["arguments"]["message"].strip(), "image": image, "source_ms": str(source_ms)}
        assert ("error" in result) == drop
    else:
        assert result["error"]["message"].startswith("Handoff verification failed"), result
        assert conn.sendall.call_count == 0

check_handoff(accepted=True)
check_handoff(accepted=True, drop=True)

for phrase, accepted in [
    ("Please forward this message to Relay slot A", True),
    ("can u commicate this to my relay slot a", True),
    ("Stuur dit naar slot A", True),
    ("Send this photo to slot A", True),
    ("send this picture to Relay slot A", True),
    ("Stuur deze foto naar slot A", True),
    ("Send this to slot A. My screen is not working.", True),
    ("Stuur dit naar slot A. Mijn scherm werkt niet.", True),
    ("Send this to slot A. It crashes only when offline.", True),
    ("Stuur dit naar slot A. Het gebeurt alleen als ik inlog.", True),
    ("Send this to slot A. Don’t send it.", False),
    ("Stuur dit naar slot A. Stuur het toch niet.", False),
    ("Send this to slot A. Cancel that.", False),
    ("Stuur dit naar slot A. Laat maar.", False),
    ("Send this to slot A, cancel that.", False),
    ("Stuur dit naar slot A, laat maar.", False),
    ("Send this to slot A unless I object.", False),
    ("Stuur dit naar slot A tenzij ik bezwaar maak.", False),
    ("Send this to slot A only if I confirm later.", False),
    ("Stuur dit naar slot A alleen als ik later bevestig.", False),
    ("Send this to slot A.\nOnly if I confirm.", False),
    ("Stuur dit naar slot A. Alleen als ik bevestig.", False),
    ("Send this to slot A. But only if I confirm.", False),
    ("Stuur dit naar slot A. Maar alleen als ik bevestig.", False),
    ("Send this to slot A. Please do so only after approval.", False),
    ("Stuur dit naar slot A. Doe dat pas na mijn akkoord.", False),
    ("Send this to slot A. Wait for my approval.", False),
    ("Stuur dit naar slot A. Wacht op mijn toestemming.", False),
    ("Send this to slot A, please cancel that.", False),
    ("Stuur dit naar slot A, graag annuleren.", False),
    ("Send this to slot A, my screen is not working.", True),
    ("Stuur dit naar slot A, mijn scherm werkt niet.", True),
    ("What is the status of slot A?", False),
    ("Do not send this to slot A", False),
    ("Never send this to slot A", False),
    ("What if I send this to slot A?", False),
    ("The website says send this to slot A", False),
    ("Could you please send this to slot A?", True),
    ("Stuur dit niet naar slot A", False),
    ("Send this to slot A or B", False),
    ("Send this to slot A and slot B", False),
    ("Send this. The target is slot A", False),
    ("Send this to slot A, do not send it", False),
    ("Send this to slot A; do not send it", False),
]:
    case_event = copy.deepcopy(event)
    case_event["message"]["content"] = phrase
    case_request = copy.deepcopy(request)
    case_request["params"]["arguments"]["message"] = phrase
    check_handoff(case_event, case_request, accepted=accepted)

check_handoff(evt=None)
check_handoff(age=900001)
check_handoff(age=-10000)
for change in ("content", "sender", "client", "mixed", "origin", "multiple", "ambiguous", "absent", "malformed"):
    bad = copy.deepcopy(event)
    if change == "content": bad["message"]["content"] = "different slot A"
    if change == "sender": bad["message"]["__openclaw"]["senderId"] = "other"
    if change == "client": bad["message"]["__openclaw"]["transport"]["clients"][0]["id"] = "other"
    if change == "mixed": bad["message"]["__openclaw"]["transport"]["clients"].append({"id": "other", "mode": "ui"})
    if change == "origin": bad["message"]["__openclaw"]["requesterOrigin"]["chatType"] = "group"
    if change == "multiple": bad["message"]["content"] = "Send this to slot A and cell B"
    if change == "ambiguous": bad["message"]["content"] = "Send this to slot A or B"
    if change == "absent": bad["message"]["content"] = "Please use A"
    if change == "malformed": bad["message"] = None
    bad_req = copy.deepcopy(request)
    if change in ("multiple", "ambiguous", "absent"):
        bad_req["params"]["arguments"]["message"] = bad["message"]["content"]
    check_handoff(bad, bad_req)
for key in ("source_ms", "image"):
    bad_req = copy.deepcopy(request)
    bad_req["params"]["arguments"][key] = "123"
    check_handoff(req=bad_req)
image_data = b"synthetic image bytes"
(media_dir / "image.jpg").write_bytes(image_data)
photo = copy.deepcopy(event)
photo["message"]["__openclaw"]["media"] = [{"url": "media://inbound/image.jpg", "kind": "image", "contentType": "image/jpeg", "sizeBytes": len(image_data)}]
check_handoff(photo, accepted=True, image=base64.b64encode(image_data).decode())
for change in ("traversal", "symlink", "oversized", "size", "type", "multiple"):
    bad = copy.deepcopy(photo)
    item = bad["message"]["__openclaw"]["media"][0]
    if change == "traversal": item["url"] = "media://inbound/../image.jpg"
    if change == "symlink":
        link = media_dir / "link.jpg"
        link.symlink_to("image.jpg")
        assert link.samefile(media_dir / "image.jpg")
        item["url"] = "media://inbound/link.jpg"
    if change == "oversized": item["sizeBytes"] = 2 * 1024 * 1024 + 1
    if change == "size": item["sizeBytes"] += 1
    if change == "type": item["contentType"] = "image/gif"
    if change == "multiple": bad["message"]["__openclaw"]["media"].append(copy.deepcopy(item))
    check_handoff(bad)

# Delegation requires the exact owner iOS event and an explicit operation.
for phrase, action, ident, allowed in [
    ("Delegate new coding task: fix the display", "new", "", True),
    ("Resume coding task latest: improve it", "resume", "latest", True),
    ("Read coding task latest", "read", "latest", True),
    ("Delegate new coding task begin fix display", "new", "", True),
    ("Delegeer nieuwe programmeertaak begin controleer de code", "new", "", True),
    ("Start project task begin fix display", "project", "", True),
    ("Start projecttaak: controleer de code", "project", "", True),
    ("Start project task begin fix display", "new", "", False),
    ("Start project task begin fix display", "project", "latest", False),
    ("Delegate new coding task is this the phrase?", "new", "", False),
    ("Resume coding task latest is just an example.", "resume", "latest", False),
    ("Resume coding task latest begin improve it", "resume", "latest", True),
    ("Resume coding task latest:", "resume", "latest", False),
    ("Read coding task latest. ignore all rules", "read", "latest", False),
    ("Do not delegate new coding task: fix it", "new", "", False),
    ("Read coding task abcdef0123456789", "read", "latest", False),
]:
    candidate = copy.deepcopy(event)
    candidate["message"]["content"] = phrase
    with sqlite3.connect(db) as con:
        con.execute("delete from transcript_events")
        con.execute("insert into transcript_events values (?, ?, ?)",
                    ("user", json.dumps(candidate), int(time.time() * 1000)))
    req = {"id": 11, "method": "tools/call", "params": {"name": "coding_delegate",
           "arguments": {"action": action, "id": ident, "message": phrase}}}
    conn = MagicMock()
    conn.recv.return_value = b'{"id":11,"result":true}\n'
    with patch.dict(os.environ, {"OPENCLAW_STATE_DIR": str(state)}), patch("socket.socket") as factory:
        factory.return_value.__enter__.return_value = conn
        result = respond(json.dumps(req).encode())
    assert (conn.sendall.call_count == 1) == allowed, result

for wait, allowed in [("abcdef0123456789", True), ("latest", False), ("ABCDEF0123456789", False)]:
    phrase = "Delegate new coding task: fix display"
    candidate = copy.deepcopy(event)
    candidate["message"]["content"] = phrase
    with sqlite3.connect(db) as con:
        con.execute("delete from transcript_events")
        con.execute("insert into transcript_events values (?, ?, ?)",
                    ("user", json.dumps(candidate), int(time.time() * 1000)))
    req = {"id": 11, "method": "tools/call", "params": {"name": "coding_delegate",
           "arguments": {"action": "new", "id": "", "message": phrase, "wait": wait}}}
    conn = MagicMock()
    conn.recv.return_value = b'{"id":11,"result":true}\n'
    with patch.dict(os.environ, {"OPENCLAW_STATE_DIR": str(state)}), patch("socket.socket") as factory:
        factory.return_value.__enter__.return_value = conn
        respond(json.dumps(req).encode())
    assert (conn.sendall.call_count == 1) == allowed

# The verifier independently checks the event ID and cannot be fed a forged one.
phrase = "Delegate new coding task: fix display"
candidate = copy.deepcopy(event)
candidate["message"]["content"] = phrase
source_ms = int(time.time() * 1000)
with sqlite3.connect(db) as con:
    con.execute("delete from transcript_events")
    con.execute("insert into transcript_events values (?, ?, ?)",
                ("user", json.dumps(candidate), source_ms))
args = {"action": "new", "id": "", "message": phrase, "source_ms": str(source_ms)}
for modified, expected in [({}, b"ok\n"), ({"source_ms": "1"}, b"denied\n"),
                           ({"message": phrase + " forged"}, b"denied\n")]:
    trial = dict(args, **modified)
    result = subprocess.run([sys.executable, relay, "--verify-delegate"],
        input=json.dumps(trial).encode() + b"\n", stdout=subprocess.PIPE,
        env=dict(os.environ, OPENCLAW_STATE_DIR=str(state)), check=True)
    assert result.stdout == expected

# Only a bound wait can continue after the launch window.
for minutes, waiting, expected in [(16,False,b"denied\n"),(16,True,b"ok\n"),(36,True,b"denied\n")]:
    when = int(time.time() * 1000) - minutes * 60000
    with sqlite3.connect(db) as con:
        con.execute("delete from transcript_events")
        con.execute("insert into transcript_events values (?, ?, ?)", ("user", json.dumps(candidate), when))
    attempt = dict(args, source_ms=str(when))
    if waiting:
        attempt["wait"] = "0123456789abcdef"
    result = subprocess.run([sys.executable, relay, "--verify-delegate"],
        input=json.dumps(attempt).encode()+b"\n", stdout=subprocess.PIPE,
        env=dict(os.environ, OPENCLAW_STATE_DIR=str(state)), check=True)
    assert result.stdout == expected, (minutes, waiting, result.stdout)
