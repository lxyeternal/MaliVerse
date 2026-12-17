"""Stand-in for api_server.run_tool_in_process (must be importable by pool workers)."""


def run(tool_name, skill_path, skill_id, llm_context=None):
    if skill_id.startswith("spin"):
        while True:
            pass
    if skill_id.startswith("balloon"):
        import time
        hoard = []
        while True:
            hoard.append(bytearray(b"\1") * (20 << 20))
            time.sleep(0.1)
    return tool_name, 0, "{}", 0.01
