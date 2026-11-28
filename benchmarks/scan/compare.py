"""Compare two mehscan executables on identical inputs (Linux)."""
import argparse
import csv
import json
from multiprocessing import get_context
import os
from pathlib import Path
import subprocess
import time

def verify(before, after):
    # Keep parsed reports out of the timing driver's resident set. On Linux,
    # a child's high-water mark can include resident pages inherited at fork.
    left = json.loads(subprocess.check_output(before))
    right = json.loads(subprocess.check_output(after))
    if left != right:
        raise ValueError(f'Scan reports differ for {before[2]} at {before[-1]} jobs')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    base = parser.add_mutually_exclusive_group(required=True)
    base.add_argument('--baseline', type=Path, help='Executable before the change')
    base.add_argument('--rust', type=Path, help='Reference executable for a Rust versus .NET comparison')
    candidate = parser.add_mutually_exclusive_group(required=True)
    candidate.add_argument('--candidate', type=Path, help='Executable after the change')
    candidate.add_argument('--dotnet', type=Path, help='.NET executable for a Rust versus .NET comparison')
    parser.add_argument('--inputs', type=Path, required=True, help='Parent directory of workload directories')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=10)
    parser.add_argument('--jobs', type=int, nargs='+', default=[1, 4], help='Worker counts to compare (default: 1 4)')
    args = parser.parse_args()
    if args.samples < 1 or any(j < 1 for j in args.jobs):
        parser.error('Samples and worker counts must be positive')
    args.output.mkdir(parents=True, exist_ok=True)
    engines = {name: path.resolve() for name, path in (
        ('baseline', args.baseline), ('rust', args.rust), ('candidate', args.candidate), ('dotnet', args.dotnet)
    ) if path is not None}
    with (args.output/'samples.csv').open('w', newline='') as raw:
        writer = csv.writer(raw)
        writer.writerow(('workload','jobs','pair','order','engine','wall_ms','user_ms','system_ms','peak_rss_kib'))
        for workload in sorted(args.inputs.iterdir()):
            if not workload.is_dir():
                continue
            for jobs in args.jobs:
                def command(engine):
                    return [engines[engine], 'scan', workload.resolve(), '--format', 'json', '--jobs', str(jobs)]
                # The first full read also warms the file cache. Compare parsed JSON so escaping is immaterial.
                validation = get_context('spawn').Process(target=verify, args=tuple(command(name) for name in engines))
                validation.start()
                validation.join()
                if validation.exitcode != 0:
                    raise RuntimeError(f'Output verification failed for {workload.name}')
                for engine in engines:
                    subprocess.run(command(engine), stdout=subprocess.DEVNULL, check=True)
                for pair in range(1, args.samples + 1):
                    order = list(engines) if pair % 2 else list(reversed(engines))
                    for slot, engine in enumerate(order, 1):
                        start = time.perf_counter_ns()
                        child = subprocess.Popen(command(engine), stdout=subprocess.DEVNULL)
                        _, status, usage = os.wait4(child.pid, 0)
                        elapsed = time.perf_counter_ns() - start
                        child.returncode = os.waitstatus_to_exitcode(status)
                        if child.returncode:
                            raise RuntimeError(f'{engine} exited with {child.returncode}')
                        writer.writerow((workload.name,jobs,pair,slot,engine,round(elapsed/1e6,3),
                                         round(usage.ru_utime*1000,3),round(usage.ru_stime*1000,3),usage.ru_maxrss))
                    raw.flush()
                print(f'{workload.name}, jobs={jobs}: reports match, {args.samples} measured pairs', flush=True)
if __name__ == '__main__':
    main()
