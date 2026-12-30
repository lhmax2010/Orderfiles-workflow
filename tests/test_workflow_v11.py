"""Product-independent gate mutations, including a real host LLVM linker archive."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow/v1"),str(ROOT/"workflow/generic")]
from bootstrap import equivalent, verify_observation, verify_freeze
from native_link import compare_native_closures
from rpm_temp import rpm_args
from provenance import descriptor, write
from release_validator import archive_inputs, response_policy
from toolchain import route_reasons


class WorkflowV11(unittest.TestCase):
    def test_actual_host_reproduce(self):
        linker = os.environ.get("K1_HOST_LLD") or shutil.which("ld.lld")
        if not linker or not shutil.which("cc"):
            self.skipTest("requires host cc and LLD")
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"unit.c").write_text("int hot(void){return 42;}\n")
            subprocess.run(["cc","-fPIC","-c","unit.c","-o","unit.o"],cwd=root,check=True)
            def link(name,extra):
                subprocess.run([linker,"-shared","-o","unit.so","unit.o",*extra,"--reproduce="+name+".tar"],cwd=root,check=True)
            link("stock",[])
            stock=root/"stock.so"
            shutil.copyfile(root/"unit.so",stock)
            link("observed",["-Map=unit.map"])
            equivalent({"unit":descriptor(stock)},{"unit":descriptor(root/"unit.so")},{},{},root)
            link("changed",["--build-id=sha1"])
            with self.assertRaisesRegex(ValueError,"PRE_STRIP_ELF_CHANGED"):
                equivalent({"unit":descriptor(stock)},{"unit":descriptor(root/"unit.so")},{},{},root)
            with self.assertRaisesRegex(ValueError,"closure differs"):
                compare_native_closures(root/"stock.tar",root/"changed.tar",None)
            public_order = root / "release.order"
            public_order.write_text("hot\n")
            guest_order = root / "unit.so.order"
            guest_order.symlink_to(public_order)
            link("ordered", ["--symbol-ordering-file=" + str(guest_order)])
            with self.assertRaisesRegex(ValueError, "captured orderfile differs from publication"):
                compare_native_closures(root/"stock.tar", root/"ordered.tar", public_order)
            compare_native_closures(root/"stock.tar", root/"ordered.tar", guest_order)
            for flag in ("--icf=all","-icf=safe","--symbol-ordering-file=unapproved","--call-graph-profile-sort=cdsort"):
                with self.subTest(flag=flag),self.assertRaisesRegex(ValueError,"unapproved"):
                    response_policy([*archive_inputs(root/"stock.tar")[1],flag],"captured-defaults")

    def test_auxiliary_observation_and_frozen_inventory(self):
        with self.assertRaisesRegex(ValueError,"OBSERVER_CHANGED"):
            verify_observation({"argv":["-shared"],"actual_argv":["-shared","--build-id"],"selected":False,"deviations":[]})
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"repo").mkdir()
            write(root/"freeze.json",{"packages":{},"inventory":["unavailable"]})
            with self.assertRaisesRegex(ValueError,"frozen RPM closure"):
                verify_freeze(root/"freeze.json")

    def test_route_admission(self):
        observed=dict(linker_family="LLD",compiler_family="clang",compiler="24.1",linker="24.1",
                      architecture="aarch64",entry_bare=True)
        version={"version":"24.1"}
        site=dict(architecture="aarch64",guest_lld=version,guest_compilers={"cc":version},
                  tools={k:version for k in ("clang","lld","llvm_profdata")},compiler_rt=version)
        self.assertEqual(route_reasons(observed,site),{"entry":[],"temporal":[]})
        self.assertIn("LINKER_NOT_LLD",route_reasons({**observed,"linker_family":"GNU"},site)["entry"])
        self.assertIn("COMPILER_NOT_CLANG",route_reasons({**observed,"compiler_family":"other"},site)["temporal"])
        self.assertIn("COMPILER_RT_VERSION_MISMATCH",route_reasons(observed,{**site,"compiler_rt":{"version":"23"}})["temporal"])

    def test_rpm_payload_and_source_checkout_mutations(self):
        from bootstrap import check_source, verify_linker
        from bootstrap_root import prove_payload
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            package = folder/"packaging"
            package.mkdir()
            spec = package/"fixture.spec"
            spec.write_text("""Name: orderfile-fixture
Version: 1
Release: 1
Summary: Private selftest fixture
License: MIT
BuildArch: noarch
%description
Bootstrap file identity fixture.
%install
mkdir -p %{buildroot}/usr/lib
printf 'fixed payload' > %{buildroot}/usr/lib/libfixture.so
%files
%attr(0644,root,mail) /usr/lib/libfixture.so
""")
            profile = {"spec":"packaging/fixture.spec", "source_members":[
                {**descriptor(spec), "path":"packaging/fixture.spec"}]}
            self.assertEqual(check_source(profile,folder),{"verified_members":1})
            (package/"unregistered.patch").touch()
            with self.assertRaisesRegex(ValueError,"snapshot members"):
                check_source(profile,folder)
            completed = subprocess.run(rpm_args("-bb", "--define", "_topdir " + str(folder/"rpmbuild"),
                                                spec, tool="rpmbuild"), text=True, capture_output=True)
            self.assertEqual(completed.returncode, 0, "rpmbuild: " + completed.stderr)
            rpm, = (folder/"rpmbuild/RPMS").rglob("*.rpm")
            root = folder/"root"
            library = root/"usr/lib/libfixture.so"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"fixed payload")
            from bootstrap_root import verify_groups
            (root/"etc").mkdir()
            (root/"etc/group").write_text("mail:x:17:\n")
            mapping = folder/"gid_map"
            mapping.write_text(f"17 {os.getgid()} 1\n")
            self.assertEqual(verify_groups(root, {"fixture":rpm}, mapping), {"fixture":1})
            mapping.write_text(f"17 {os.getgid()+1} 1\n")
            with self.assertRaisesRegex(ValueError, "installed RPM group differs"):
                verify_groups(root, {"fixture":rpm}, mapping)
            target = {"targets":[{"soname":library.name,"installed_variant":"ordinary"}]}
            prove_payload(target,{"libdir":"usr/lib"},{"fixture":rpm},root)
            library.write_bytes(b"replaced")
            with self.assertRaisesRegex(ValueError,"INSTALLED_PAYLOAD_MISMATCH"):
                prove_payload(target,{"libdir":"usr/lib"},{"fixture":rpm},root)
            linker = Path(os.environ.get("K1_HOST_LLD") or shutil.which("ld.lld"))
            actual = descriptor(linker)
            verify_linker(Path("/"),actual,actual)
            with self.assertRaisesRegex(ValueError,"PRODUCT_LINKER_IDENTITY_MISMATCH"):
                verify_linker(Path("/"),descriptor(rpm),actual)

    def test_private_report_joins_release_placement_and_scene_rows(self):
        from unittest.mock import patch
        sys.path.insert(0, str(ROOT/"tools"))
        import product_evidence
        from cli import where
        from provenance import read, sha
        profile = ROOT/"workflow/v1/profiles/glib-kdbus.json"
        with TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            root = scratch/"glib2"/sha(profile)
            root.mkdir(parents=True)
            payload = root/"example.rpm"
            payload.write_bytes(b"fixture")
            manifest = root/"target.json"
            write(manifest,{})
            generation = root/"generation"
            generation.mkdir()
            write(generation/"coverage.json",{"observed_identities":2})
            write(generation/"exclusions.json",{"categories":{"INLINE_ONLY":1}})
            order = generation/"release.order"
            order.write_text("ranked\n")
            for route in ("entry","temporal"):
                documents = {
                    "release":{"rpms":{"example":descriptor(payload)}},
                    "generate":{"targets":{"first":{"selection":"ORDERED","target":descriptor(manifest),
                                                    "order":descriptor(order)},
                                           "second":{"selection":"BASELINE","reason":"unobserved target"}}},
                    "validate":{"targets":{"first":{"layout":{"placed_ranks":1}}}}}
                for stage, document in documents.items():
                    directory = where(root,route,stage)
                    directory.mkdir(parents=True)
                    write(directory/"result.json",document)
                    write(directory/"state.json",{"result":descriptor(directory/"result.json")})
            write(root/"COMPARISON.json",{"pages":[{"scene":s,"baseline_pages":2,"entry_pages":1,"temporal_pages":2}
                                                   for s in ("TRAIN","HELD_OUT")]})
            argv = ["orderfile-workflow","report","--profile",str(profile),"--state-dir",str(scratch)]
            with patch.object(sys,"argv",argv),patch.object(product_evidence,"summary",return_value=[{"status":"PASS"}]):
                product_evidence.publish()
            report = read(root/"PRODUCT_REPORT.json")
            self.assertEqual(set(report["pages"]),{"TRAIN","HELD_OUT"})
            target = report["routes"]["entry"]["targets"]
            self.assertEqual(target["first"]["placement_percent"],100)
            self.assertEqual(target["second"]["fallback_reason"],"unobserved target")
            self.assertEqual(report["routes"]["temporal"]["rpms"]["example"]["sha256"],sha(payload))

    def test_observer_preserves_product_compiler_alias_and_arguments(self):
        from provenance import read, sha
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            stock, wrapped = root/"stock", root/"wrapped"
            stock.mkdir()
            wrapped.mkdir()
            cc = Path(shutil.which("cc"))
            original = stock/"product-cc"
            original.symlink_to(cc)
            wrapper = wrapped/original.name
            wrapper.symlink_to(ROOT/"workflow/v1/cc-wrapper")
            config = root/"config.json"
            evidence = root/"evidence"
            write(config,{"stage":"observe","instrument_objects":[],"evidence":str(evidence),
                          "compilers":{original.name:{"path":str(cc),"sha256":sha(cc)}}})
            env = {**os.environ, "PATH":os.pathsep.join((str(wrapped),str(stock),os.environ["PATH"])),
                   "ORDERFILE_LINK_CONFIG":str(config)}
            (root/"probe.c").write_text("int probe(void){return 7;}\n")
            args = ["-c","probe.c","-o","probe.o"]
            subprocess.run([wrapper,*args],cwd=root,env=env,check=True,stderr=subprocess.PIPE)
            record, = (evidence/"compile").glob("*/record.json")
            row = read(record)
            self.assertEqual(row["argv"],[str(original),*args])
            self.assertIsNone(row["depfile"])
            original.unlink()
            original.symlink_to(shutil.which("true"))
            changed = subprocess.run([wrapper,*args],cwd=root,env=env,capture_output=True,text=True)
            self.assertNotEqual(changed.returncode,0)
            self.assertIn("PRODUCT_COMPILER_IDENTITY_MISMATCH",changed.stderr)

    def test_release_does_not_mark_baseline_objects_as_instrumented(self):
        from provenance import read, sha
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            cc = Path(shutil.which("cc"))
            original = root/"product-cc"
            original.symlink_to(cc)
            wrappers = root/"wrappers"
            wrappers.mkdir()
            wrapper = wrappers/original.name
            wrapper.symlink_to(ROOT/"workflow/v1/cc-wrapper")
            config = root/"config.json"
            evidence = root/"evidence"
            write(config, {"stage": "release", "instrument_objects": [str(root/"probe.o")],
                           "evidence": str(evidence),
                           "compilers": {original.name: {"path": str(cc), "sha256": sha(cc)}}})
            env = {**os.environ, "PATH": os.pathsep.join((str(wrappers), str(root), os.environ["PATH"])),
                   "ORDERFILE_LINK_CONFIG": str(config)}
            (root/"probe.c").write_text("int probe(void) { return 7; }\n")
            subprocess.run([wrapper, "-c", "probe.c", "-o", "probe.o"], cwd=root, env=env, check=True)
            record, = (evidence/"compile").glob("*/record.json")
            row = read(record)
            self.assertFalse(row["instrumented"])
            self.assertFalse(any(arg.startswith(("-finstrument", "-fprofile", "-ftemporal")) for arg in row["argv"]))

    def test_real_newc_accepts_only_member_mtimes_inside_both_builds(self):
        from io import BytesIO
        from payload import compare_newc, build_window
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder/"data").write_bytes(b"actual fixture bytes")
            stock = subprocess.run(["cpio", "-o", "-H", "newc"], cwd=folder, input=b"data\n",
                                   capture_output=True, check=True).stdout
            mtime = int(stock[46:54],16)
            new_time = f"{mtime+10:08x}".encode()
            observed = bytearray(stock)
            observed[46:54] = new_time
            windows = [(mtime-1,mtime), (mtime+10,mtime+11)]

            def compare(data, bounds=windows):
                return compare_newc(BytesIO(stock), BytesIO(data), bounds)

            self.assertEqual(compare(observed),1)
            for label, offset in (("mode",21), ("filesize",61), ("contents",stock.index(b"actual fixture bytes"))):
                with self.subTest(label=label):
                    changed = observed.copy()
                    changed[offset] ^= 1
                    self.assertIsNone(compare(changed))
            for bounds in ([(mtime+1,mtime+2),windows[1]], [windows[0],(mtime+8,mtime+9)]):
                with self.assertRaisesRegex(ValueError, "OUTSIDE_BUILD_WINDOW"):
                    compare(observed,bounds)
            log = folder/"gbs.log"
            log.write_text('[    0s] host started "build demo.spec" at Fri Dec 11 05:37:40 UTC 2026.\n'
                           '[  665s] host finished "build demo.spec" at Fri Dec 11 05:48:45 UTC 2026.\n')
            self.assertEqual(build_window(log,"demo.spec"),[1796967460,1796968125])
            with self.assertRaisesRegex(ValueError,"WINDOW_UNPROVEN"):
                build_window(log,"a-different.spec")

    def test_required_closure_defers_alternate_until_forced_requirements_are_known(self):
        from bootstrap_root import required_closure
        requires = {"app":["/bin/tool","lib"],"lib":["provider"],"provider":[]}
        candidates = {"/bin/tool":{"provider","alternative"},"provider":{"provider"},"lib":{"lib"}}
        self.assertEqual(required_closure(["app"], requires.__getitem__, candidates.__getitem__),
                         {"app","lib","provider"})
        requires["lib"] = []
        with self.assertRaisesRegex(ValueError,"unresolved or ambiguous"):
            required_closure(["app"], requires.__getitem__, candidates.__getitem__)

    def test_script_interpreter_matches_guest_elf_and_rejects_ambiguous_registration(self):
        from bootstrap_root import binfmt_entry
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            registry = directory / "registry"
            registry.mkdir()
            binary = directory / "rpm"
            binary.write_bytes(Path(sys.executable).read_bytes()[:64])
            magic = binary.read_bytes()[16:20]
            record = ("enabled\ninterpreter /usr/bin/qemu-example-binfmt\nflags: P\n"
                      f"offset 16\nmagic {magic.hex()}\nmask feffffff\n")
            (registry / "guest").write_text(record)
            self.assertEqual(binfmt_entry(binary, registry), ("/usr/bin/qemu-example-binfmt", "P"))
            (registry / "other").write_text(record)
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                binfmt_entry(binary, registry)
            binary.write_bytes(b"unrelated")
            self.assertIsNone(binfmt_entry(binary, registry))

    def test_script_mount_cleanup_preserves_product_directory_mode(self):
        from bootstrap_root import remove_placeholder
        with TemporaryDirectory() as tmp:
            parent = Path(tmp) / "bin"
            parent.mkdir()
            path = parent / "qemu-fixture"
            path.touch()
            stat = path.stat()
            identity = (stat.st_dev, stat.st_ino)
            parent.chmod(0o555)
            try:
                with self.assertRaisesRegex(ValueError, "placeholder changed"):
                    remove_placeholder(path, (stat.st_dev, stat.st_ino + 1))
                remove_placeholder(path, identity)
                self.assertFalse(path.exists())
                self.assertEqual(parent.stat().st_mode & 0o7777, 0o555)
            finally:
                parent.chmod(0o755)

    def test_rpm_script_child_status(self):
        from bootstrap_root import script_results
        dispatch = "D: %post(pkg): execv(/bin/sh) pid 4\n"
        waited = "D: %post(pkg): waitpid(4) rc 4 status 7f00\n"
        self.assertEqual(script_results(dispatch + waited), ([{"script":"%post(pkg)", "exit":127}],True))
        self.assertEqual(script_results(dispatch), ([],False))
        self.assertFalse(script_results(dispatch + waited.replace("rc 4","rc 3"))[1])
