import json
import shlex
import shutil
import subprocess
import unittest
from pathlib import Path

import yaml


TEMPLATE = Path(__file__).resolve().parents[1] / "extras" / "agent-templates" / "vm-native-auditor.yaml"
FIXTURE = r"""
function Get-CimInstance {
    param($ClassName, $Property)
    switch ($ClassName) {
        Win32_OperatingSystem { [pscustomobject]@{BuildNumber='20348'; SystemDrive='C:'} }
        Win32_Service {
            [pscustomobject]@{Name='MSSQLSERVER'; StartMode='Auto'}
            [pscustomobject]@{Name='MSSQL$example'; StartMode='Manual'}
            [pscustomobject]@{Name='Other'; StartMode='Auto'}
        }
        Win32_PageFileUsage {
            [pscustomobject]@{Name='C:\pagefile.sys'}
            [pscustomobject]@{Name='D:\pagefile.sys'}
        }
        default { throw 'Unexpected guest request' }
    }
}
function Get-Disk {
    [pscustomobject]@{BusType='NVMe'; FriendlyName='NVMe Direct Disk'}
    [pscustomobject]@{BusType='NVMe'; FriendlyName='Managed disk'}
}
function Get-ItemPropertyValue { 0 }
function Test-Path { $true }
"""


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell is required for the simulated guest")
class NativeProbeTests(unittest.TestCase):
    def probe(self, overrides=""):
        prompt = yaml.safe_load(TEMPLATE.read_text(encoding="utf-8"))["spec"]["system_prompt"]
        command, = [line.removeprefix("PROBE: ") for line in prompt.splitlines() if line.startswith("PROBE: ")]
        self.assertNotRegex(command, r"[*?\[\]]", "The policy must match one literal command")
        args = shlex.split(command)
        # Execute the guest expression with local doubles, never the Azure CLI.
        script = args[args.index("--scripts") + 1]
        return subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command",
                               FIXTURE + overrides + "\n" + script], capture_output=True, text=True, timeout=30)

    def test_only_readiness_values_leave_the_guest(self):
        result = self.probe()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "probe": "vm-ready-v1", "build": "20348", "nvmeStart": 0, "startOverride": True,
            "localNvmeCount": 1, "sqlEngines": 2, "sqlAutomatic": 1, "pagefilesOffSystem": 1,
        })

    def test_failed_driver_read_does_not_emit_successful_evidence(self):
        result = self.probe("function Get-ItemPropertyValue { Write-Error 'Guest read failed' }")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Guest read failed", result.stderr)
        self.assertEqual(result.stdout.strip(), "")
