#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Require precise failure from altered/truncated mathematical-domain fixtures."""
from pathlib import Path
import subprocess,sys,tempfile
binary,corpus=map(Path,sys.argv[1:])
lines=corpus.read_text(encoding='ascii').splitlines()
records=[line for line in lines if line and not line.startswith('#')]
assert len(records)==7
wrong_flag=records.copy();parts=wrong_flag[2].split('|');parts[1]='1';wrong_flag[2]='|'.join(parts)
wrong_point=records.copy();parts=wrong_point[0].split('|');parts[-2:]=['0'*64,'0'*64];wrong_point[0]='|'.join(parts)
cases={'truncated':records[:-1],'duplicated':records+[records[-1]],'wrong-admissibility':wrong_flag,'off-curve':wrong_point}
with tempfile.TemporaryDirectory(prefix='ozmst-domain-rejections-') as directory:
 for name,values in cases.items():
  path=Path(directory)/(name+'.vec');path.write_text('\n'.join(values)+'\n',encoding='ascii')
  child=subprocess.run([str(binary),str(path)],stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
  if child.returncode!=1 or b'line ' not in child.stderr:
   raise SystemExit(name+': expected assertion failure exit 1, got '+str(child.returncode))
print('Four altered/truncated domain fixture consumers rejected with exit 1')