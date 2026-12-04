#!/usr/bin/env python3
"""Build native review artifacts using production release tooling."""
import argparse
import platform
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output',required=True,type=Path)
parser.add_argument('--target-dir',type=Path,default=ROOT/'target')
args=parser.parse_args()
components=['sdk','service']
if platform.system() in ('Darwin','Windows'):components.append('desktop')
for component in components:
    subprocess.run([sys.executable,str(ROOT/'tools/release.py'),'--component',component,
                    '--target-dir',str(args.target_dir),'--output',str(args.output/component)],check=True,cwd=ROOT)
