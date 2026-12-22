"""Tests for the CLI --no-capture switch."""
import os
import sys
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import cli_ui  # noqa: E402


def make_cli(**kwargs):
    config = {"network": {}, "database": {}, "phishing": {}, "detection": {}}
    with patch.object(cli_ui, "DatabaseManager"), \
         patch.object(cli_ui, "ThreatIntelligence"), \
         patch.object(cli_ui, "NetworkAnalyzer"), \
         patch.object(cli_ui, "PacketSniffer") as sniffer_cls:
        cli = cli_ui.NetWatcherCLI(config, {}, **kwargs)
    return cli, sniffer_cls.return_value


def test_no_capture_skips_sniffer_start():
    cli, sniffer = make_cli(no_capture=True)
    assert cli._begin_capture() is None
    sniffer.start_capture.assert_not_called()


def test_capture_starts_by_default():
    cli, sniffer = make_cli()
    assert cli._begin_capture() is None
    sniffer.start_capture.assert_called_once_with()


def test_capture_failure_is_returned_not_raised():
    cli, sniffer = make_cli()
    sniffer.start_capture.side_effect = PermissionError("admin required")
    assert cli._begin_capture() == "admin required"
