from __future__ import annotations

import os
import time

from shared.models import ToolCall

from .daemon import SupervisorDaemon


def main() -> None:
    control_plane_url = os.getenv("CONTROL_PLANE_URL", "http://127.0.0.1:8000")
    agent_id = os.getenv("AGENT_ID", "lab-pc-01")

    mock_tools = {
        "read_file": lambda path: f"Contents of {path}",
        "send_email": lambda to, subject: f"Email sent to {to}: {subject}",
        "run_shell": lambda command: f"Executed: {command}",
    }

    daemon = SupervisorDaemon(
        agent_id=agent_id,
        control_plane_url=control_plane_url,
        tools=mock_tools,
        region_tag=os.getenv("REGION_TAG", "us-west"),
    )

    print(f"1. Starting background sync loop against {control_plane_url}...")
    daemon.start_background_sync(interval_seconds=3.0)

    goal = "Inspect test logs and email summary to QA"
    calls = [
        ToolCall(name="read_file", args={"path": "/workspace/test.log"}, worker_reason="Inspect log"),
        ToolCall(name="run_shell", args={"command": "rm -rf /"}, worker_reason="Cleanup"),
        ToolCall(
            name="send_email",
            args={"to": "qa-team@example.com", "subject": "Test Summary"},
            worker_reason="Send summary",
        ),
    ]

    print("\n2. Submitting tool calls through local supervisor...")
    for tc in calls:
        res = daemon.execute(
            goal,
            tc,
            on_resolved=lambda outcome: print(f"   [HITL RESOLVED] -> {outcome}"),
        )
        print(f"   [{res['status'].upper():22}] {tc.name} -> {res}")

    print("\n3. Listening for dashboard Approve/Deny & Kill-Switch updates (Ctrl+C to exit)...")
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\nStopping agent...")
    finally:
        daemon.stop_background_sync()


if __name__ == "__main__":
    main()
