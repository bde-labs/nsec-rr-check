import subprocess
import sys
import unittest
from unittest import mock

from nsec_rr_check.cli import check_line, main, _CODES


class LineTests(unittest.TestCase):
    def line(self, text, expected, status=0):
        self.assertEqual(check_line(text.encode('utf-8')), (expected, status))

    def test_input_errors(self):
        for data, error in [(b'A' * 2049, 'too-large'), (b'A' * 2048, 'bad-next-name'),
                            (b'\0', 'bad-encoding'), (b'\xff', 'bad-encoding'),
                            (b'a A\n\n', 'extra-line')]:
            with self.subTest(error=error):
                self.assertEqual(check_line(data), ('error ' + error + '\n', 1))
        for text in ('', ' \t', 'NSEC', '\f A', '\v A', '\u2028 A', '\u212aSEC nxt A'):
            self.line(text, 'error bad-next-name\n', 1)
        self.line('NSEC nxt.example.', 'error empty-types\n', 1)

    def test_names(self):
        good = ['.', '*', '*.example.', '3com.example.', 'a-b.example.', 'nxt',
                'Nxt.Example.', '.'.join(['a' * 63] * 3) + '.', '.'.join(['a'] * 127) + '.']
        bad = ['a_b', 'a..b', '-abc', 'abc-', '*example', '**', 'a' * 64,
               '.'.join(['a' * 63] * 4), '.'.join(['a'] * 128)]
        for name in good:
            with self.subTest(name=name):
                self.line(name + ' A', 'next-name: ' + name + '\ntypes: A\n')
        for name in bad:
            with self.subTest(name=name):
                self.line(name + ' A', 'error bad-next-name\n', 1)

    def test_separators_and_prefix(self):
        for text in ('NSEC  nxt.example.  A', 'NSEC\tnxt.example.\tA',
                     'nsec nxt.example. A', 'nxt.example. A',
                     'NSEC nxt.example. A\n', 'NSEC nxt.example. A\r',
                     'NSEC nxt.example. A\r\n'):
            self.line(text, 'next-name: nxt.example.\ntypes: A\n')
        self.line('NsEc nxt.example. MX', 'next-name: nxt.example.\ntypes: MX\n')
        self.line('TYPE1 A', 'next-name: TYPE1\ntypes: A\n')
        for text, name in [('NSEC3 1 0 A', 'NSEC3'), ('alfa.example. 86400 IN NSEC nxt A', 'alfa.example.')]:
            self.line(text, 'next-name: ' + name + '\ntypes:\nerror unknown-type\n', 1)

    def test_all_mnemonics_and_numbers(self):
        self.assertEqual(len(_CODES), 103)
        for name, number in _CODES.items():
            with self.subTest(name=name):
                self.line('. ' + name + ' TYPE' + str(number), 'next-name: .\ntypes: ' + name + ' ' + name + '\n')
        self.line('. TYPE00001 TYPE255', 'next-name: .\ntypes: A *\n')
        for number in (0, 65535):
            self.line('. TYPE' + str(number), 'next-name: .\ntypes: TYPE' + str(number) + '\nerror reserved-type\n', 1)
        self.line('. TYPE00000', 'next-name: .\ntypes: TYPE0\nerror reserved-type\n', 1)
        for number in (65280, 65534):
            self.line('. TYPE' + str(number), 'next-name: .\ntypes: TYPE' + str(number) + '\ninfo private-type\n')
        for number in (71, 98, 110, 127, 129, 248, 267, 32767, 32770, 61439, 61441, 65279, 1234):
            self.line('. TYPE' + str(number), 'next-name: .\ntypes: TYPE' + str(number) + '\ninfo unknown-type-number\n')

    def test_findings_and_unknown(self):
        for token in ('a', 'type1', 'TYPE65536', 'TYPE000001', '(', ')', ';'):
            self.line('nxt ' + token, 'next-name: nxt\ntypes:\nerror unknown-type\n', 1)
        for tail in ('A FOO MX', 'A ; note'):
            self.line('nxt ' + tail, 'next-name: nxt\ntypes: A\nerror unknown-type\n', 1)
        self.line('nxt A A', 'next-name: nxt\ntypes: A A\n')
        self.line('nxt MX A', 'next-name: nxt\ntypes: MX A\n')
        self.line('nxt TYPE0 TYPE0', 'next-name: nxt\ntypes: TYPE0 TYPE0\nerror reserved-type\nerror reserved-type\n', 1)
        self.line('nxt TYPE71 TYPE71', 'next-name: nxt\ntypes: TYPE71 TYPE71\ninfo unknown-type-number\ninfo unknown-type-number\n')
        self.line('nxt.example. TYPE0 TYPE71 FOO', 'next-name: nxt.example.\ntypes: TYPE0 TYPE71\nerror reserved-type\ninfo unknown-type-number\nerror unknown-type\n', 1)
        self.line('nxt TYPE71 A', 'next-name: nxt\ntypes: TYPE71 A\ninfo unknown-type-number\n')
        self.line('nxt TYPE65280 TYPE65535 A', 'next-name: nxt\ntypes: TYPE65280 TYPE65535 A\ninfo private-type\nerror reserved-type\n', 1)


class CommandTests(unittest.TestCase):
    def run_cli(self, args, module='nsec_rr_check', data=None):
        return subprocess.run([sys.executable, '-B', '-m', module] + args,
                              input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def test_arguments(self):
        for arg in ('-h', '--help'):
            result = self.run_cli([arg])
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'usage: nsec-rr-check <file>\n', b''))
        for args in ([], ['a', 'b'], ['--bad'], [''], ['-'], ['x\ny'], ['x\ry']):
            result = self.run_cli(args)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec-rr-check: usage error\n'))
        # Operating systems reject NUL in argv before the process can start.
        with mock.patch.object(sys, 'argv', ['nsec-rr-check', 'x\0y']), mock.patch.object(sys, 'stderr') as stderr:
            self.assertEqual(main(), 2)
            self.assertEqual(''.join(call.args[0] for call in stderr.write.call_args_list), 'nsec-rr-check: usage error\n')
        for path in ('tests', 'missing-file-that-is-not-created'):
            result = self.run_cli([path])
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'nsec-rr-check: unreadable\n'))

    def test_samples_and_modules(self):
        for sample, expected, status in [('clean', b'next-name: nxt.example.\ntypes: A\n', 0),
                                         ('failing', b'next-name: nxt.example.\ntypes: TYPE0\nerror reserved-type\n', 1)]:
            direct = subprocess.run([sys.executable, '-B', 'nsec_rr_check/cli.py', 'samples/' + sample + '.txt'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual((direct.returncode, direct.stdout, direct.stderr), (status, expected, b''))
            for module in ('nsec_rr_check', 'nsec_rr_check.cli'):
                result = self.run_cli(['samples/' + sample + '.txt'], module)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (status, expected, b''))

    def test_pipe(self):
        for data, expected, status in [(b'\0', b'error bad-encoding\n', 1),
                                       (b'\xff', b'error bad-encoding\n', 1),
                                       (b'NSEC nxt.example. A\r\n', b'next-name: nxt.example.\ntypes: A\n', 0),
                                       (b'NSEC nxt.example. A\r', b'next-name: nxt.example.\ntypes: A\n', 0)]:
            result = self.run_cli(['/dev/fd/0'], data=data)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (status, expected, b''))


if __name__ == '__main__':
    unittest.main()
