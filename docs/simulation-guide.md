# Simulation guide

How to run a full attack and response on your own computer, and record it for the demo.

You will see an attacker guess passwords on the Aster Vale employee portal. The agents investigate the alert
and propose to block the address. You approve, and the portal refuses the attacker from the next request.

| What | Address | Role |
| --- | --- | --- |
| SOC console | <http://127.0.0.1:8000> | The agents investigate, you decide |
| Employee portal | <http://127.0.0.1:8080> | The web server `app-01` of Aster Vale |
| Access log | <http://127.0.0.1:8080/monitor> | What `app-01` accepts and refuses, live |
| Attacker | a terminal | Guesses passwords from `185.12.3.4` |

There are two separate logins:

| Login | Username | Password |
| --- | --- | --- |
| SOC console | The one you create in [step 4](#1-prepare-your-computer), such as `analyst` | The one you choose in step 4. Only its hash is saved |
| Employee portal | Any Aster Vale employee, such as `lina.mansouri` | `PORTAL_PASSWORD` in your `.env`, the same for everyone |

- [1. Prepare your computer](#1-prepare-your-computer)
- [2. Check everything before you record](#2-check-everything-before-you-record)
- [3. Record the simulation](#3-record-the-simulation)
- [4. Start again for another take](#4-start-again-for-another-take)
- [5. If something goes wrong](#5-if-something-goes-wrong)
- [6. What to say, and what not to say](#6-what-to-say-and-what-not-to-say)
- [7. Take the two screenshots of the report](#7-take-the-two-screenshots-of-the-report)

## 1. Prepare your computer

You do this once. You need Docker with Compose v2, about 16 GB of memory and 20 GB of free disk. The tests of section 2
also need Python 3.11 and Node.js 22.22.2 or later. Run every command from the root of the repository, in Linux, macOS
or WSL.

1. **Get three folders from the team**, about 270 MB together. They are not on GitHub. Put them here:

   ```text
   artifacts/vector/preparation/full-original-f97bf368e379c4aa/
   artifacts/vector/embeddings/full-original-e2a5f24af9584b18/
   artifacts/vector/models/aa8f8b060edb00e03bfdd08813a2949946c8ba55/
   ```

   On Linux, run `id -u` and `id -g`. If one of them is not 1000, write both in `.env` as `CYBERSOC_UID=` and
   `CYBERSOC_GID=`.

2. **Create the Neo4j password** with step 2 of the [quick start](../README.md#quick-start).

3. **Choose a password for the employee portal.** Every employee of the portal uses it. Take a long one that is not in
   the list of the attacker, such as the one below.

   ```sh
   echo 'PORTAL_PASSWORD=valley-purple-flower' >> .env
   ```

4. **Create your user for the SOC console.** The command asks for a password of at least 12 characters. Your name appears
   next to each decision.

   ```sh
   docker compose run --rm --no-deps --build app python -m cybersoc.api add-user analyst
   ```

5. **Start the SOC, then the portal.**

   ```sh
   docker compose up -d --build --wait
   docker compose up -d --build --wait portal
   ```

   The first start takes a long time: the programs and the model fill about 14 GB of disk. The container needs its own
   copy of the model, even if Ollama is already installed on your computer. Later starts take about two minutes,
   because the search has to load.

## 2. Check everything before you record

**The automatic tests.** Each command must end without a failure.

```sh
npm --prefix frontend ci
npm --prefix frontend test

python3.11 -m venv .venv
.venv/bin/python -m pip install --constraint requirements/dev.txt -e '.[dev]'
.venv/bin/python -m pytest tests/portal tests/agents/test_executor.py tests/agents/test_sandbox.py
```

**The pages.** Look at them in a browser window of 1920×1080, with the zoom at 100%.

- [ ] You can sign in to the console. It shows a green dot, "Aster Vale" and your name at the top right.
- [ ] **Alerts** lists 13 alerts. "Repeated failed logins from an outside address" has the status **New**.
- [ ] **Knowledge graph** finds `db-01`.
- [ ] The access log says **Connected to the SOC**, and its blocked addresses are **None**.
- [ ] You can sign in to the portal as `lina.mansouri`, with the password from `.env`.

**One complete rehearsal.** Do [section 3](#3-record-the-simulation) once without recording. Note how long the investigation
takes on your computer, then [start again](#4-start-again-for-another-take).

## 3. Record the simulation

Sign in to the console, then open the access log and a terminal before you start. To show the sign-in page in the video,
sign out first. Make the text of the terminal large.

| Step | What you do | What the viewer sees |
| --- | --- | --- |
| 1. The attack | In the terminal: `docker compose run --rm attacker` | "wrong password" every two seconds. The same attempts appear in the access log, from `185.12.3.4` |
| 2. The alert | Console, **Alerts**: open "Repeated failed logins from an outside address", then **Start investigation** | The five steps of the case |
| 3. The agents | Wait. The attack continues | Triage, then the searches in the graph, the documents and the threat intelligence, then the response |
| 4. The evidence | Read the findings and the AI assessment. Click a reference such as `[E1]` | The reference opens the evidence behind the sentence |
| 5. The decision | Write a short comment, **Approve**, then **Yes, approve** | "185.12.3.4 is blocked" and "Verified" |
| 6. The proof | Show the terminal, then the access log | The answer changes to "REFUSED, this address is blocked", and the marks turn red |
| 7. Nobody else is blocked | Sign in to the portal as `lina.mansouri` | The employee still works normally |
| 8. The record | Console: **Response**, then **Activity log** | Who approved what, and when |

Stop the attacker with Ctrl+C.

On a laptop without a graphics card, this investigation took a little more than five minutes, and other alerts about three.
The whole video has a maximum of five minutes, so cut this wait when you edit. Keep the first seconds of each step,
because they show that the agents work live.

**The model can write other words each time.** For this alert we expect "True positive" and "Block IP address
185.12.3.4". Read the proposed action before you approve. If it is different, do not approve it:
[start again](#4-start-again-for-another-take), or use the take to show that the human has the last word.

Two more scenes, if you have time:

- **The human says no.** Start another alert and choose **Reject**. The case closes, and **Response** lists it under
  "Not carried out".
- **Inside a case.** The **Trace** tab shows each step, search and model call, with its time and its versions.

## 4. Start again for another take

An approved action has no undo button. This command deletes **all the cases and their decisions** on your computer. The
model, the graph and the users stay.

```sh
docker compose stop app
docker compose run --rm --no-deps app rm -rf artifacts/agents/api
docker compose up -d --wait app
docker compose restart portal
```

After about two minutes, the 13 alerts are new again, and the access log is empty.

To stop everything without deleting anything:

```sh
docker compose --profile company down
```

## 5. If something goes wrong

| Problem | What to do |
| --- | --- |
| The app does not start | `docker compose logs app`. A missing or changed file in `artifacts/vector/` is the most common reason |
| `port is already allocated` for 8080 | Add `PORTAL_PORT=8090` to `.env`, start the portal again, and use port 8090 |
| `Pool overlaps with other one` | Another Docker network uses `185.12.3.0/29`. Find it with `docker network ls`, and remove it if you do not need it |
| The access log says "No connection to the SOC" | The app has not started yet. Wait until `docker compose ps` says it is healthy |
| The attacker is refused at the start | The address is still blocked by an earlier take. [Start again](#4-start-again-for-another-take) |
| You forgot the console password | Run the command of step 4 again with the same name, then `docker compose restart app` |
| The console asks you to sign in again | A session lasts 12 hours, and a restart of the app ends it |
| You forgot the portal password | It is in `.env`. Without it, `docker compose logs portal` shows one for this start |
| The case fails | Open its **Trace** tab to see the step, then `docker compose logs app` |

## 6. What to say, and what not to say

**True, and worth saying**

- The block is real inside this closed network: another program enforces it on real connections.
- The model only proposes. It cannot run a command, and it cannot reach the portal.
- The portal can only read the approved controls. It cannot see the cases or change the list.

**Please be exact about this**

- Aster Vale is an invented company, and everything runs on one computer.
- The alert was written before the demo. The attacker shows the same attack live, but it does not create the alert.
- The portal applies three actions: a blocked address, a disabled account, and the isolation of `app-01`. A ticket, or
  the isolation of another host, is only recorded.

## 7. Take the two screenshots of the report

The [report](../README.md) has a place ready for two images. Take them during the demo, on the computer with the graphics
card. Use a browser window of 1600×900 or 1920×1080 with the zoom at 100%, and capture the page only: no browser tabs, no
password and no personal folder.

| Image | File in `docs/screenshots/` | Place in the report |
| --- | --- | --- |
| 1. The block works | `portal-block.png` | Section 5.3 |
| 2. The monitoring page | `monitoring.png` | Section 7 |

**Image 1, during steps 5 to 7 of the recording**

1. Keep the access log open at <http://127.0.0.1:8080/monitor>, with the attacker running.
2. Sign in to the portal as `lina.mansouri` in another tab, just after you approve the block.
3. Go back to the access log and capture it within about 20 seconds.

The image must show the three results together: "Wrong password" from `185.12.3.4`, then "Refused, address blocked" from
the same address, and "Signed in" for the employee. "Blocked addresses" must show `185.12.3.4`.

**Image 2, after the recording**

1. Investigate four other alerts, and decide each one: approve some, reject at least one.
2. Open **AI monitoring**, then the **Agents** tab, and press **Reload**.
3. Capture the page with the time per step.

**Put them in the report**

1. Save the two files with the exact names above.
2. In `README.md`, search for `DEMO SCREENSHOT`. For each one, delete the line that starts with `<!--` and the line that
   starts with `end`. The image line between them stays.
3. Look at the page on GitHub before you merge.

The two other images of a case are already in the report. If you take `case-investigation.png` or `case-trace.png` again,
change the times in section 5.2 and the caption in section 7, so that they match the new image.
