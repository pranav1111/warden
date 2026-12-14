"""When should a long run stop because the laptop is getting hot or full? (macOS, no extra packages)

`pmset -g therm` stayed silent on 14 Dec 2026 although the laptop was clearly hot, so this file reads other signals. Nothing here
measures degrees. The signals are: the heat level that macOS gives to apps, memory, the power supply, and the speed of the work.
"""
import re
import subprocess
import time
from pathlib import Path

HEAT = 'ObjC.import("Foundation"); $.NSProcessInfo.processInfo.thermalState'
SLOWEST_STEP = 40           # seconds. A normal question takes 10 to 20
SLOWEST_MODEL = 17          # tokens per second. qwen2.5:14b writes 22 to 24 on this laptop
MORE_SWAP = 2048            # MB on top of what was swapped out at the start of the block


def output(*command: str) -> str:
    return subprocess.run(command, capture_output=True, text=True, timeout=20, check=False).stdout


def number(text: str, pattern: str = r"(\d+)") -> float | None:
    found = re.findall(pattern, text)
    return float(found[-1]) if found else None


def read() -> dict:
    """Signals that cannot be read are None. `reason_to_stop` treats that as a reason: a silent alarm is the mistake to avoid."""
    levels = [number(output("osascript", "-l", "JavaScript", "-e", HEAT)), number(output("notifyutil", "-g", "com.apple.system.thermalpressurelevel"), r"(\d+)\s*$")]
    return {"heat": None if None in levels else max(levels), "memory": number(output("sysctl", "-n", "kern.memorystatus_vm_pressure_level")),
            "swap_mb": number(output("sysctl", "-n", "vm.swapusage"), r"used = ([\d.]+)M"), "mains": "AC Power" in output("pmset", "-g", "batt")}


def model_speed(log: Path) -> float | None:
    """Tokens per second of the last answer, from the log of `ollama serve`."""
    return number(log.read_text(errors="ignore")[-20000:], r"\|\s+eval time =.*?([\d.]+) tokens per second") if log.exists() else None


def reason_to_stop(now: dict, start: dict, step_s: float = 0, speed: float | None = None) -> str | None:
    missing = [k for k in ("heat", "memory", "swap_mb") if now[k] is None]
    if missing:
        return f"cannot read {', '.join(missing)}"
    if now["heat"] >= 1:
        return f"macOS reports heat level {now['heat']:.0f}"
    if now["memory"] >= 2:
        return f"memory is short (level {now['memory']:.0f})"
    if now["swap_mb"] - start["swap_mb"] > MORE_SWAP:
        return f"{now['swap_mb'] - start['swap_mb']:.0f} MB more were swapped out"
    if not now["mains"]:
        return "running on battery"
    if step_s > SLOWEST_STEP:
        return f"one step took {step_s:.0f} s"
    if speed is not None and speed < SLOWEST_MODEL:
        return f"the model is down to {speed:.0f} tokens per second"
    return None


class Block:
    """At most `minutes` of work. `go_on(step_s)` is called after every step, rests, and returns False when the block has to end."""

    def __init__(self, minutes: float, pause: float, log: Path | None = None):
        self.start, self.t0, self.budget, self.pause, self.log = read(), time.monotonic(), minutes * 60, pause, log
        self.reason = reason_to_stop(self.start, self.start)

    def go_on(self, step_s: float) -> bool:
        speed = model_speed(self.log) if self.log else None
        self.reason = reason_to_stop(read(), self.start, step_s, speed)
        if not self.reason and time.monotonic() - self.t0 + self.pause > self.budget:
            self.reason = "block finished"
        if self.reason:
            return False
        if step_s > 3:                       # a refused question costs almost nothing, so it needs no rest
            time.sleep(self.pause)
        return True
