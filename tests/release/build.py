#!/usr/bin/env python3
"""Build native review artifacts using production release tooling."""
import argparse
import platform
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'tools'))
from release import TARGETS
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output',required=True,type=Path)
parser.add_argument('--target-dir',type=Path,default=ROOT/'target')
parser.add_argument('--expected-target',help='Reject a CI runner with the wrong native architecture')
args=parser.parse_args()
if args.expected_target and TARGETS.get((platform.system(),platform.machine().lower())) != args.expected_target:
    parser.error('Native runner architecture does not match the artifact target')
components=['sdk','service']
if platform.system() in ('Darwin','Windows'):components.append('desktop')
for component in components:
    subprocess.run([sys.executable,str(ROOT/'tools/release.py'),'--component',component,
                    '--target-dir',str(args.target_dir),'--output',str(args.output/component)],check=True,cwd=ROOT)
