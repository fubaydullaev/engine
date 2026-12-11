#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and execute the standalone Ozmst provider scope against an explicit OpenSSL prefix."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

TARGETS = ["ozmst_prov", "test_ozmst285", "test_ozmst286_provider", "test_ozmst286_alg2_lifecycle", "test_ozmst286_alg2_domains", "test_ozmst285_explicit",
           "test_ozmst270_provider", "test_ozmst286_alg1_provider", "test_ozmst270_alg1_provider",
           "test_ozmst270", "test_ozmst270_alg2", "test_ozmst270_alg1", "test_ozmst285_alg1",
           "test_ozmst286_alg1", "test_ozmst286_alg1_secure", "test_ozmst286", "test_ozmst286_alg1_generate",
           "test_ozmst270_alg1_keys", "test_ozmst285_alg1_r", "test_ozmst285_alg1_128",
           "test_ozmst285_alg1_key", "test_ozmst285_alg1_checked"]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory(text):
    names = [test["name"] for test in json.loads(text).get("tests", [])]
    if len(names) < 26 or len(set(names)) != len(names) or any(not name.startswith("test_ozmst") for name in names):
        raise ValueError("Expected at least 26 unique scoped Ozmst CTests")
    required = {"test_ozmst286_alg1_secure", "test_ozmst286_alg2_domains-with-ozmst-provider", "test_ozmst286_alg2_domain_rejections",
                "test_ozmst286_alg2_lifecycle-with-ozmst-provider"}
    if not required.issubset(names):
        raise ValueError("Missing required numerical EC lifecycle/domain tests")
    return names


def executed(path, expected):
    cases = ET.parse(path).findall(".//testcase")
    names = [case.get("name") for case in cases]
    if not cases or len(names) != len(expected) or set(names) != set(expected):
        raise ValueError("Executed CTest selection differs from configured scope")
    for case in cases:
        if case.find("failure") is not None or case.find("error") is not None or case.find("skipped") is not None:
            raise ValueError("CTest failed or skipped: " + str(case.get("name")))
        if case.get("status") not in (None, "run", "passed"):
            raise ValueError("CTest did not run: " + str(case.get("name")))
    return len(cases)


def run(command, root, output, label, records, env):
    print("Running " + label, flush=True)
    log = output / (label + ".log")
    with log.open("w", encoding="utf-8") as stream:
        result = subprocess.run([str(x) for x in command], cwd=root, stdin=subprocess.DEVNULL,
                                stdout=stream, stderr=subprocess.STDOUT, env=env, timeout=900)
    records.append({"step": label, "argv": [str(x) for x in command], "exit_code": result.returncode})
    text = log.read_text(encoding="utf-8", errors="replace")
    if result.returncode:
        raise RuntimeError(label + " failed:\n" + "\n".join(text.splitlines()[-60:]))
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New directory outside the checkout")
    parser.add_argument("--compiler", help="C compiler, otherwise CMake/environment default")
    parser.add_argument("--cmake", default="cmake")
    parser.add_argument("--ctest", default="ctest")
    parser.add_argument("--ninja", help="Explicit Ninja executable if not on PATH")
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[2]
    output, prefix = args.output.resolve(), args.openssl_root.resolve(strict=True)
    if output.is_relative_to(root) or not 1 <= args.jobs <= 64:
        raise ValueError("New external output directory and job count in 1..64 required")
    output.mkdir(parents=True)
    records = []
    env = os.environ.copy()
    env["PATH"] = str(prefix / "bin") + os.pathsep + env.get("PATH", "")
    if os.name != "nt":
        env["LD_LIBRARY_PATH"] = os.pathsep.join([str(prefix / "lib"), str(prefix / "lib64"),
                                                 env.get("LD_LIBRARY_PATH", "")]).rstrip(os.pathsep)
    env["OPENSSL_CONF"] = str(root / "test/ozmst-provider.cnf")
    try:
        cmake, ctest = shutil.which(args.cmake), shutil.which(args.ctest)
        if cmake is None or ctest is None:
            raise ValueError("CMake/CTest executables not found")
        openssl = prefix / "bin" / ("openssl.exe" if os.name == "nt" else "openssl")
        if not openssl.is_file():
            raise ValueError("Explicit prefix must contain its own installed openssl executable")
        version = run([openssl, "version", "-a"], root, output, "openssl-version", records, env)
        build = output / "build"
        command = [cmake, "-S", root, "-B", build, "-G", "Ninja", "-DOPENSSL_ROOT_DIR=" + str(prefix),
                   "-DOZMST_BUILD_PROVIDER=ON", "-DGOST_BUILD_PROVIDER=OFF", "-DGOST_BUILD_ENGINE=OFF",
                   "-DGOST_BUILD_STATIC_ENGINE=OFF", "-DSKIP_PERL_TESTS=ON",
                   "-DPython3_EXECUTABLE=" + sys.executable]
        if args.compiler:
            command += ["-DCMAKE_C_COMPILER=" + args.compiler]
        if args.ninja:
            command += ["-DCMAKE_MAKE_PROGRAM=" + args.ninja]
        run(command, root, output, "configure", records, env)
        cache = (build / "CMakeCache.txt").read_text(encoding="utf-8")
        for name, value in [("OZMST_BUILD_PROVIDER", "ON"), ("GOST_BUILD_PROVIDER", "OFF"),
                            ("GOST_BUILD_ENGINE", "OFF"), ("GOST_BUILD_STATIC_ENGINE", "OFF")]:
            if name + ":BOOL=" + value not in cache.splitlines():
                raise ValueError("Unexpected provider configuration: " + name)
        run([cmake, "--build", build, "--parallel", str(args.jobs), "--target"] + TARGETS,
            root, output, "build", records, env)
        modules = [p for p in build.rglob("ozmstprov.*") if p.suffix in (".dll", ".so", ".dylib")]
        if len(modules) != 1:
            raise ValueError("Expected one independently loadable Ozmst module")
        module = modules[0]
        env["OPENSSL_MODULES"] = str(module.parent)
        providers = run([openssl, "list", "-providers", "-provider", "default", "-provider", "ozmstprov"],
                        root, output, "provider-load", records, env)
        if "ozmstprov" not in providers or "gostprov" in providers:
            raise ValueError("Independent provider load was not established")
        names = inventory(run([ctest, "--test-dir", build, "-R", "^test_ozmst", "--show-only=json-v1"],
                              root, output, "test-inventory", records, env))
        run([ctest, "--test-dir", build, "-R", "^test_ozmst", "--output-on-failure", "--no-tests=error",
             "--output-junit", output / "result.xml"], root, output, "tests", records, env)
        count = executed(output / "result.xml", names)
        report = {"complete": True, "openssl": version.strip(), "module": str(module), "module_sha256": sha(module),
                  "configured_test_names": names, "executed_passing_tests": count, "commands": records,
                  "standalone_provider_load": True, "gost_provider_enabled": False,
                  "scope": "Scoped standalone provider CTests, not legacy GOST/TLS CI or production conformance"}
        (output / "validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({k: v for k, v in report.items() if k != "commands"}, indent=2), flush=True)
        return 0
    except Exception as error:
        (output / "validation.json").write_text(json.dumps({"complete": False, "error": str(error),
                                                           "commands": records}, indent=2) + "\n", encoding="utf-8")
        raise


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
