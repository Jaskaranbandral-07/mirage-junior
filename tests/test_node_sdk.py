import os
import shutil
import subprocess
import pytest


def test_node_express_sdk_behavior():
    """Execute tests/test_node_sdk.js under Node.js to verify Express SDK parity."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("Node.js runtime not installed")

    test_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_node_sdk.js")
    res = subprocess.run([node_bin, test_script], capture_output=True, text=True, timeout=15)
    assert res.returncode == 0, f"Node SDK test failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    assert "ALL_NODE_SDK_TESTS_PASSED" in res.stdout
