"""Run the agent comparison on the GPU machine and keep every output in docs/agents/gpu-run/.

Three runs on the 30 dev alerts, with the same model and settings: the agents with search, the
agents without search, and one prompt without search. The verdicts are never read: the scoring is
done later, on another machine. The instructions are in docs/agents/gpu-run/README.md.

    python scripts/agents/gpu_run.py                   # the three runs
    python scripts/agents/gpu_run.py gpu-multi-both    # only this one
"""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TextIO

CASES = "artifacts/agents/cases/dev.jsonl"
CONFIG = "configs/agents-dev.yaml"
MODEL, MODEL_ID = "qwen3.5:4b-q4_K_M", "d8b0f5e9760c"
RUNS = {  # run id: mode, search
    "gpu-multi-both": ("multi", "both"),
    "gpu-multi-none": ("multi", "none"),
    "gpu-single-none": ("single", "none"),
}
OUTPUT = Path("artifacts/agents/eval")
SHARED = Path("docs/agents/gpu-run")
KEPT = ("settings.json", "answers.jsonl", "audit.jsonl")  # what the scoring needs


def show(command: list[str], out: TextIO) -> str:
    """Run a command and write its output to the screen and the shared file. An error stops."""
    lines = []
    text = "\n$ " + " ".join(command) + "\n"
    with subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8"
    ) as process:
        print(text, end="", flush=True)
        out.write(text)
        for line in process.stdout:
            print(line, end="", flush=True)
            out.write(line)
            out.flush()
            lines.append(line)
    if process.returncode != 0:
        raise SystemExit(f"stopped: exit code {process.returncode}. Push {SHARED} as it is.")
    return "".join(lines)


def share(name: str) -> None:
    (SHARED / name).mkdir(exist_ok=True)
    for file in KEPT:
        if (OUTPUT / name / file).exists():
            shutil.copyfile(OUTPUT / name / file, SHARED / name / file)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("runs", nargs="*", help=f"default: all of {', '.join(RUNS)}")
    chosen = parser.parse_args().runs or list(RUNS)
    if unknown := sorted(set(chosen) - set(RUNS)):
        raise SystemExit(f"unknown runs: {unknown}; known: {list(RUNS)}")
    if existing := [name for name in chosen if (OUTPUT / name).exists()]:
        raise SystemExit(f"already in {OUTPUT}: {existing}. Delete these folders to run again.")
    python = sys.executable
    with (SHARED / "output.txt").open("a", encoding="utf-8", newline="\n") as out:
        if MODEL_ID not in show(["ollama", "list"], out):
            raise SystemExit(f"the model {MODEL} ({MODEL_ID}) is missing: ollama pull {MODEL}")
        show([python, "evaluation/tools/export.py", "dev", "agents", CASES], out)
        for name in chosen:
            mode, search = RUNS[name]
            command = [python, "scripts/agents/evaluate.py", "run", "--cases", CASES]
            command += ["--mode", mode, "--search", search, "--config", CONFIG, "--run-id", name]
            try:
                show(command, out)
                show(["ollama", "ps"], out)  # the context size and the share on the GPU
            finally:  # a run that stopped in the middle also shares what it has
                share(name)
        show(["ollama", "stop", MODEL], out)
    print(f"\nDone. Now push {SHARED} (see its README.md).")


if __name__ == "__main__":
    main()
