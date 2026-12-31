# WebProxy CLI

A **web-panel with an interactive terminal** to manage reverse TCP connections via browser.
The system allows remote clients to connect to the server through **TCP**, while an operator can interact with them through **/cli/** in the browser.

---

## 🌐 Address

* **Web Panel:**
  [`http://opentty.fun/cli/`](http://opentty.fun/cli/)

* **TCP Bind Server:**
  `opentty.fun:4096`

---

## 🚀 How it Works

1. Create an account at `/cli/register` with just a **username** and **password** (stored in PostgreSQL via `DATABASE_URL`).

2. A **TCP client** connects to the server at `opentty.fun:4096`.

   * It receives the legacy `Password: ` banner and sends its **WebProxy username**.
   * The server checks that username/password pair in PostgreSQL; on a mismatch it replies `Access denied.` and closes the connection.
   * If approved, it receives back a **unique session ID** (`conn_id`).

3. The operator logs in at `http://opentty.fun/cli/` with the site credentials and sees **only their own devices**.

   * Select a device to open the interactive web terminal.

4. The panel uses **long polling** (`/cli/receive`) to display client output in real time.

   * Commands are sent via `/cli/send`.
   * Active sessions are controlled via `/cli/session`.

---

## 🖥️ Screens

### 🔑 Login / Register

* URL: `/cli/`, `/cli/register`
* Fields: **Username**, **Password**

### 💻 Devices

* URL: `/cli/devices`
* Lists online devices registered with the same WebProxy username and their session IDs.

### 💻 Terminal

* URL: `/cli/terminal`
* Features:

  * Console with history
  * Command input
  * **Clear** button
  * **Disconnect** button
  * Active session indicator

---

## 📡 Main Endpoints

### Terminal CLI

`cli.py` connects to the same account and device from the terminal:

```bash
python3 cli.py                       # log in, pick a device, open interactive shell
python3 cli.py -u alice -p secret    # pass credentials and save them for next time
python3 cli.py --list                # list your online devices (reuses saved login)
python3 cli.py --device a1b2c3d4     # attach directly to a device ID
python3 cli.py register              # create an account
python3 cli.py passwd                # change your password (updates saved login)
python3 cli.py --forget              # erase saved credentials for the current URL
python3 cli.py --no-save             # do not write credentials to disk this run
```

Successful logins and registrations are saved per server URL in
`~/.config/pproxy/credentials.json` (mode `0600`) so `cli.py` does not prompt
again; `logout` removes the saved entry, `passwd` updates its password, and
stale saved credentials trigger a single re-prompt. Override the file location
with `PPROXY_CREDENTIALS`.

Environment defaults: `PPROXY_URL` (`http://opentty.fun`), `PPROXY_USER`, `PPROXY_PASS`.
Inside the shell, type `/exit` or press Ctrl-D to leave the device session.

### Web CLI

* `GET /cli/` → Login page
* `GET /cli/devices.json` → JSON list of the logged-in account's devices
* `POST /cli/register` → Create account (username + password)
* `POST /cli/login` → Site authentication
* `GET /cli/devices` → Devices belonging to the logged-in account
* `GET|POST /cli/password` → Change the logged-in account's password (current, new, confirm)
* `POST /cli/select` → Open a device terminal
* `GET /cli/terminal` → Web Terminal
* `POST /cli/send` → Send commands
* `GET /cli/receive` → Receive output (long polling)
* `GET /cli/session` → Session status
* `POST /cli/logout` → Log out

### Utility API

* `GET /api/json` → Returns IP, port, agent, and method
* `GET /api/ip` → IP only
* `GET /api/ua` → User-Agent only
* `GET /api/headers` → Read Request Headers

---

## ⚙️ Requirements

* **Python 3.9+**
* Libraries (see `requirements.txt`):

  * `flask`
  * `flask_cors`
  * `requests`
  * `psycopg[binary]`

* Environment: `DATABASE_URL` pointing at the PostgreSQL database holding the `users` table.

---

## 💻 Using with OpenTTY

You can use this to access and control your OpenTTY on dumbphones with only GPRS _no local WI-FI support_.
**Note:** It requires OpenTTY 1.17 or newer with **Lua**

1. Create your account at `http://opentty.fun/cli/register` (username + password).

2. Download `proxy.lua` script:

   * Package **WebProxy** at _Yang Package Manager_
   * Or with curl `curl -o shprxy opentty.fun/apps/27.1/net/proxy.lua`

3. Run Lua Script:

   * `shprxy [webproxy-username]`
   * The phone sends your WebProxy username (the `Password: ` prompt is kept for compatibility with older scripts).
   * It prints `WebProxy ID: [id]`; the same ID shows up under **Your Devices** after logging in at [WebPanel](http://opentty.fun/cli/).
   * If the username does not match a site account, the server rejects it and `shprxy` exits.

---

## ▶️ Running Locally

Clone the repository and run the Flask + TCP server:

```bash
git clone http://github.com/mrlima4095/pproxy.git
cd pproxy

pip install -r requirements.txt
export DATABASE_URL='postgresql://user:pass@host:5432/dbname'

python app.py
```

* Web: `http://127.0.0.1:10141/cli/`
* TCP: `127.0.0.1:4096`

---

## 📜 License

This project is part of **OpenTTY**.
Free to use for study purposes, with credit to the author.
