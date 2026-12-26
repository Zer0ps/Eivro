"""Exercise local staging and atomic publication without creating real disk images."""
import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('package_macos', Path(__file__).resolve().parents[1] / 'scripts/package-macos.py')
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class AppleSiliconTests(unittest.TestCase):
    def test_packaging_refuses_intel_before_staging(self):
        with mock.patch.object(package.platform, 'system', return_value='Darwin'), \
             mock.patch.object(package.platform, 'machine', return_value='x86_64'), \
             mock.patch.object(package, 'run') as run:
            with self.assertRaisesRegex(SystemExit, 'Apple Silicon'):
                package.main()
            run.assert_not_called()

    def test_rejects_intel_and_universal_payloads(self):
        for arch in ['x86_64', 'x86_64 arm64', 'arm64 x86_64']:
            with self.subTest(arch=arch), mock.patch.object(
                package.subprocess, 'check_output', return_value=arch
            ):
                with self.assertRaisesRegex(SystemExit, 'Wrong architecture'):
                    package.verify_macho(Path('xray'))

    def test_accepts_arm64_binaries_compatible_with_macos_26(self):
        for cmd, field, minimum in [('LC_BUILD_VERSION', 'minos', '26.0'),
                                     ('LC_VERSION_MIN_MACOSX', 'version', '13.0')]:
            with mock.patch.object(package.subprocess, 'check_output',
                                   side_effect=['arm64', f'cmd {cmd}\n{field} {minimum}\n']):
                package.verify_macho(Path('xray'))
        with mock.patch.object(package.subprocess, 'check_output',
                               side_effect=['arm64', 'cmd LC_BUILD_VERSION\nminos 26.1']):
            with self.assertRaisesRegex(SystemExit, 'compatibility'):
                package.verify_macho(Path('xray'))


class DiskImagesTests(unittest.TestCase):
    def exercise(self, errors):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'source'
            source.mkdir()
            (source / 'test.pkg').write_bytes(b'fixture')
            final = root / 'dist/Eivro.dmg'
            final.parent.mkdir()
            final.write_bytes(b'previous published image')
            stages = []

            def create(command, **kwargs):
                payload = Path(command[command.index('-srcfolder') + 1])
                image = Path(command[-1])
                self.assertEqual(kwargs['env']['LC_ALL'], 'C')
                self.assertEqual((payload / 'test.pkg').read_bytes(), b'fixture')
                self.assertFalse(image.exists())
                self.assertEqual(final.read_bytes(), b'previous published image')
                stages.append(image.parent)
                message = errors[len(stages)-1]
                image.write_bytes(b'partial' if message else b'complete')
                return subprocess.CompletedProcess(command, int(bool(message)), stdout=message)

            with mock.patch.object(package.subprocess, 'run', side_effect=create), \
                    mock.patch.object(package.time, 'sleep') as sleep, contextlib.redirect_stderr(io.StringIO()):
                if errors[-1]:
                    with self.assertRaises(subprocess.CalledProcessError):
                        package.create_dmg(source, final, 80)
                else:
                    package.create_dmg(source, final, 80)
                self.assertEqual(sleep.call_count, len(errors)-1)
            self.assertEqual(len(set(stages)), len(errors))
            self.assertTrue(all(not stage.exists() for stage in stages))
            self.assertEqual(final.read_bytes(), b'previous published image' if errors[-1] else b'complete')

    def test_transient_resource_busy_uses_fresh_attempt_and_publishes_complete_image(self):
        self.exercise(['hdiutil: create failed - Resource busy\n', ''])

    def test_resource_busy_retries_are_bounded(self):
        self.exercise(['hdiutil: create failed - Resource busy\n']*3)

    def test_other_failure_preserves_existing_image_and_is_not_retried(self):
        self.exercise(['hdiutil: create failed - No space left on device\n'])


class PublicationTests(unittest.TestCase):
    def test_missing_staged_image_preserves_entire_previous_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            stage = dist / 'attempt'
            stage.mkdir()
            pkg, dmg = stage / 'Eivro.pkg', stage / 'Eivro.dmg'
            pkg.write_bytes(b'new package')
            manifest = dist / 'SHA256SUMS-macos-arm64'
            for path in (dist / pkg.name, dist / dmg.name, manifest):
                path.write_bytes(b'previous')
            with self.assertRaises(FileNotFoundError):
                package.publish(dist, pkg, dmg)
            self.assertTrue(all(p.read_bytes() == b'previous' for p in (dist / pkg.name, dist / dmg.name, manifest)))

    def test_failed_second_rename_never_leaves_a_published_checksum(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            stage = dist / 'attempt'
            stage.mkdir()
            pkg, dmg = stage / 'Eivro.pkg', stage / 'Eivro.dmg'
            pkg.write_bytes(b'pkg')
            dmg.write_bytes(b'dmg')
            marker = dist / 'SHA256SUMS-macos-arm64'
            marker.write_bytes(b'previous manifest')
            (dist / dmg.name).mkdir()  # No file may be renamed over this destination.
            with self.assertRaises(OSError):
                package.publish(dist, pkg, dmg)
            self.assertFalse(marker.exists())

    def test_published_manifest_authenticates_both_new_outputs(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            dist = Path(tmp)
            stage = dist / 'attempt'
            stage.mkdir()
            pkg, dmg = stage / 'Eivro.pkg', stage / 'Eivro.dmg'
            pkg.write_bytes(b'pkg')
            dmg.write_bytes(b'dmg')
            package.publish(dist, pkg, dmg)
            manifest = (dist / 'SHA256SUMS-macos-arm64').read_text().splitlines()
            self.assertEqual(manifest, [
                hashlib.sha256((dist / f.name).read_bytes()).hexdigest() + '  ' + f.name
                for f in (pkg, dmg)
            ])
