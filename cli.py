#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Command-line client for the OpenTTY WebProxy (/cli/).

Log in to your WebProxy account, list your online devices, and open an
interactive terminal against one of them using the same HTTP endpoints as
the web panel.

Examples:
  python3 cli.py -u alice -p secret
  python3 cli.py --list
  python3 cli.py --url http://localhost:10141 -u alice --device a1b2c3d4
  python3 cli.py register
  python3 cli.py passwd
"""

import argparse
import getpass
import os
import re
import sys
import threading

import requests

DEFAULT_URL = os.environ.get("PPROXY_URL", "http://opentty.fun")


def html_errors(text):
    return [re.sub(r"<[^>]+>", "", m).strip()
            for m in re.findall(r'<div class="errorBox">(.*?)</div>', text, re.S)]


class ProxyClient:
    def __init__(self, base_url):
        self.base = base_url.rstrip("/")
        self.session = requests.Session()
        self.print_lock = threading.Lock()

    def url(self, path):
        return self.base + path

    def out(self, text="", end="\n"):
        with self.print_lock:
            sys.stdout.write(text + end)
            sys.stdout.flush()

    def login(self, username, password):
        r = self.session.post(
            self.url("/cli/login"),
            data={"username": username, "password": password},
            timeout=15,
        )
        r.raise_for_status()
        if "/cli/devices" not in r.url:
            errors = html_errors(r.text)
            raise RuntimeError("; ".join(errors) if errors else "login failed")
        return username

    def register(self, username, password):
        r = self.session.post(
            self.url("/cli/register"),
            data={"username": username, "password": password},
            timeout=15,
        )
        r.raise_for_status()
        if "/cli/devices" not in r.url:
            errors = html_errors(r.text)
            raise RuntimeError("; ".join(errors) if errors else "registration failed")
        return username

    def logout(self):
        try:
            self.session.post(self.url("/cli/logout"), timeout=5)
        except requests.RequestException:
            pass

    def change_password(self, current, new, confirm):
        r = self.session.post(
            self.url("/cli/password"),
            data={
                "current_password": current,
                "new_password": new,
                "confirm_password": confirm,
            },
            timeout=15,
        )
        r.raise_for_status()
        if "/cli/login" in r.url:
            raise RuntimeError("not logged in")
        errors = html_errors(r.text)
        if errors:
            raise RuntimeError("; ".join(errors))
        if "Password updated." not in r.text:
            raise RuntimeError("password update failed")

    def devices(self):
        """Return a list of {'id', 'addr', 'in_use'} for the logged-in account."""
        r = self.session.get(self.url("/cli/devices.json"), timeout=15)
        if r.ok and "json" in r.headers.get("Content-Type", ""):
            return r.json().get("devices", [])

        # Fallback for older pproxy deployments without /cli/devices.json.
        r = self.session.get(self.url("/cli/devices"), timeout=15)
        r.raise_for_status()
        if "/cli/devices" not in r.url:
            raise RuntimeError("not logged in")
        ids = re.findall(r'<div class="id">\s*([^<\s]+)\s*</div>', r.text)
        return [{"id": i, "addr": "", "in_use": False} for i in ids]

    def select(self, conn_id):
        r = self.session.post(
            self.url("/cli/select"),
            data={"conn_id": conn_id},
            allow_redirects=False,
            timeout=15,
        )
        if r.status_code not in (200, 302, 303):
            raise RuntimeError("select failed: HTTP " + str(r.status_code))
        s = self.session.get(self.url("/cli/session"), timeout=15)
        if not s.ok:
            raise RuntimeError("device session is not active")
        return s.json().get("id")

    def send(self, command):
        r = self.session.post(
            self.url("/cli/send"),
            json={"command": command},
            timeout=15,
        )
        r.raise_for_status()

    def disconnect(self):
        try:
            self.session.post(self.url("/cli/disconnect"), timeout=5)
        except requests.RequestException:
            pass

    def receive_loop(self, stop):
        while not stop.is_set():
            try:
                r = self.session.get(self.url("/cli/receive"), timeout=35)
                if r.status_code in (400, 401):
                    self.out("[cli] session lost")
                    stop.set()
                    return
                data = r.json()
                if data.get("redirect"):
                    self.out("[cli] device disconnected")
                    stop.set()
                    return
                text = data.get("output") or ""
                if text:
                    self.out(text, end="" if text.endswith("\n") else "\n")
            except requests.RequestException as e:
                if stop.is_set():
                    return
                self.out("[cli] receive error: " + str(e))
                stop.wait(1.0)

    def shell(self, conn_id):
        active = self.select(conn_id)
        self.out("[cli] connected to " + str(active or conn_id)
                 + " — type /exit or press Ctrl-D to leave")
        stop = threading.Event()
        receiver = threading.Thread(target=self.receive_loop, args=(stop,), daemon=True)
        receiver.start()
        try:
            while not stop.is_set():
                try:
                    line = input()
                except EOFError:
                    self.out()
                    break
                if line.strip() == "/exit":
                    try:
                        self.send("/exit")
                    except requests.RequestException:
                        pass
                    break
                try:
                    self.send(line)
                except requests.RequestException as e:
                    self.out("[cli] send error: " + str(e))
                    break
        except KeyboardInterrupt:
            self.out("^C")
        finally:
            stop.set()
            self.disconnect()
            receiver.join(timeout=2)


def ask(prompt, secret=False):
    return getpass.getpass(prompt) if secret else input(prompt)


def main(argv=None):
    parser = argparse.ArgumentParser(description="OpenTTY WebProxy CLI")
    parser.add_argument("action", nargs="?", default="connect",
                        choices=["connect", "login", "devices", "list", "register", "passwd", "logout"],
                        help="action to perform (default: connect)")
    parser.add_argument("-u", "--user", default=os.environ.get("PPROXY_USER"),
                        help="WebProxy username (or PPROXY_USER)")
    parser.add_argument("-p", "--pass", dest="password", default=os.environ.get("PPROXY_PASS"),
                        help="WebProxy password (or PPROXY_PASS)")
    parser.add_argument("--url", default=DEFAULT_URL,
                        help="WebProxy base URL (default: %(default)s)")
    parser.add_argument("-d", "--device", help="device ID to connect to")
    parser.add_argument("--list", action="store_true", help="list online devices and exit")
    args = parser.parse_args(argv)
    if args.list:
        args.action = "list"

    client = ProxyClient(args.url)
    username = args.user or ask("Username: ")

    try:
        if args.action == "register":
            password = args.password or getpass.getpass("Password: ")
            client.register(username.strip(), password)
            print("Registered as " + username.strip())
            return 0

        password = args.password or getpass.getpass("Password: ")
        client.login(username.strip(), password)

        if args.action == "logout":
            client.logout()
            print("Logged out.")
            return 0
        if args.action == "passwd":
            current = getpass.getpass("Current password: ")
            new = getpass.getpass("New password: ")
            confirm = getpass.getpass("Confirm new password: ")
            client.change_password(current, new, confirm)
            print("Password updated.")
            return 0

        devices = client.devices()
        if args.action in ("list", "devices"):
            if not devices:
                print("No online devices. Run 'shprxy " + username.strip() + "' on your OpenTTY phone.")
                return 0
            print("ID         ADDRESS              STATUS")
            print("------------------------------------------")
            for d in devices:
                print("{:<10} {:<19} {}".format(
                    d.get("id", ""),
                    str(d.get("addr", ""))[:19],
                    "busy" if d.get("in_use") else "online",
                ))
            return 0

        # connect / login
        if args.device:
            client.shell(args.device)
            return 0
        if not devices:
            print("No online devices. Run 'shprxy " + username.strip() + "' on your OpenTTY phone.")
            return 1
        if len(devices) == 1:
            client.shell(devices[0]["id"])
            return 0
        print("Your devices:")
        for i, d in enumerate(devices, 1):
            print("  {}. {}  {}{}".format(
                i, d.get("id", ""), d.get("addr", ""),
                " (busy)" if d.get("in_use") else "",
            ))
        choice = ask("Select device: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(devices):
            choice = devices[int(choice) - 1]["id"]
        client.shell(choice)
        return 0
    except (RuntimeError, requests.RequestException) as e:
        print("cli: " + str(e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
