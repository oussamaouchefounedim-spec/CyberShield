"""Opt-in service for an isolated Windows lab account."""

import json
import multiprocessing
import os
import sys
from pathlib import Path

import servicemanager
import win32event
import win32service
import win32serviceutil
from rules24 import RuleLedger as Ledger
from watch4 import Monitor


class Shield(win32serviceutil.ServiceFramework):
    _svc_name_ = "CyberShield4Lab24"
    _svc_display_name_ = "CyberShield 4 Lab24"

    def __init__(self, args):
        super().__init__(args)
        self.done = win32event.CreateEvent(None, 0, 0, None)

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.done)

    def SvcDoRun(self):
        root = Path(os.environ["ProgramData"]) / "CyberShield4Lab24"
        settings = json.loads((root / "service.json").read_text("utf8"))
        monitor = Monitor(Ledger(root / "state"))
        monitor.start(settings["folders"])
        try:
            win32event.WaitForSingleObject(self.done, win32event.INFINITE)
        finally:
            monitor.close()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    if len(sys.argv) > 1:
        win32serviceutil.HandleCommandLine(Shield)
    else:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(Shield)
        servicemanager.StartServiceCtrlDispatcher()
