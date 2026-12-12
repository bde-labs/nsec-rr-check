"""Check a single saved NSEC RDATA line."""

import sys

_NAMES = (
    'A NS MD MF CNAME SOA MB MG MR NULL WKS PTR HINFO MINFO MX TXT RP '
    'AFSDB X25 ISDN RT NSAP NSAP-PTR SIG KEY PX GPOS AAAA LOC NXT EID '
    'NIMLOC SRV ATMA NAPTR KX CERT A6 DNAME SINK OPT APL DS SSHFP '
    'IPSECKEY RRSIG NSEC DNSKEY DHCID NSEC3 NSEC3PARAM TLSA SMIMEA '
    'DELEGPARAM HIP NINFO RKEY TALINK CDS CDNSKEY OPENPGPKEY CSYNC ZONEMD '
    'SVCB HTTPS DSYNC HHIT BRID UNECE ISO'
).split()
_CODES = dict(zip(_NAMES, range(1, 71)))
_CODES.update(dict(zip(
    'SPF UINFO UID GID UNSPEC NID L32 L64 LP EUI48 EUI64'.split(),
    range(99, 110),
)))
_CODES.update({'NXNAME': 128})
_CODES.update(dict(zip(
    'TKEY TSIG IXFR AXFR MAILB MAILA * URI CAA AVC DOA AMTRELAY RESINFO '
    'WALLET CLA IPN AIDISCA AIINDEX'.split(), range(249, 267),
)))
_CODES.update({'TA': 32768, 'DLV': 32769, 'DELEG': 61440})
_NAMES_BY_CODE = {value: name for name, value in _CODES.items()}


def valid_name(name):
    if name == '.':
        return True
    labels = name[:-1].split('.') if name.endswith('.') else name.split('.')
    length = 1
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label != '*':
            if label[0] == '-' or label[-1] == '-':
                return False
            if any(not ('a' <= char <= 'z' or 'A' <= char <= 'Z' or
                        '0' <= char <= '9' or char == '-') for char in label):
                return False
        length += len(label) + 1
    return length <= 255


def type_code(token):
    if token in _CODES:
        return _CODES[token]
    digits = token[4:]
    if (token.startswith('TYPE') and 1 <= len(digits) <= 5 and
            all('0' <= char <= '9' for char in digits)):
        number = int(digits)
        if number <= 65535:
            return number
    return None


def check_line(data):
    if len(data) > 2048:
        return 'error too-large\n', 1
    try:
        line = data.decode('utf-8')
    except UnicodeDecodeError:
        return 'error bad-encoding\n', 1
    if '\0' in line:
        return 'error bad-encoding\n', 1
    if line.endswith('\r\n'):
        line = line[:-2]
    elif line.endswith(('\r', '\n')):
        line = line[:-1]
    if '\r' in line or '\n' in line:
        return 'error extra-line\n', 1
    tokens = line.replace('\t', ' ').split(' ')
    tokens = [token for token in tokens if token]
    if tokens and len(tokens[0]) == 4 and tokens[0].isascii() and tokens[0].lower() == 'nsec':
        tokens.pop(0)
    if not tokens or not valid_name(tokens[0]):
        return 'error bad-next-name\n', 1
    if len(tokens) == 1:
        return 'error empty-types\n', 1
    names = []
    findings = []
    failed = False
    for token in tokens[1:]:
        code = type_code(token)
        if code is None:
            findings.append('error unknown-type')
            failed = True
            break
        names.append(_NAMES_BY_CODE.get(code, 'TYPE' + str(code)))
        if code in (0, 65535):
            findings.append('error reserved-type')
            failed = True
        elif 65280 <= code <= 65534:
            findings.append('info private-type')
        elif (71 <= code <= 98 or 110 <= code <= 127 or
              129 <= code <= 248 or 267 <= code <= 32767 or
              32770 <= code <= 61439 or 61441 <= code <= 65279):
            findings.append('info unknown-type-number')
    lines = ['next-name: ' + tokens[0], 'types:' + (' ' + ' '.join(names) if names else '')]
    return '\n'.join(lines + findings) + '\n', int(failed)


def main():
    args = sys.argv[1:]
    if len(args) == 1 and args[0] in ('-h', '--help'):
        print('usage: nsec-rr-check <file>')
        return 0
    if (len(args) != 1 or not args[0] or args[0].startswith('-') or
            any(char in args[0] for char in '\r\n\0')):
        print('nsec-rr-check: usage error', file=sys.stderr)
        return 2
    try:
        with open(args[0], 'rb') as source:
            data = source.read(2049)
    except (OSError, ValueError):
        print('nsec-rr-check: unreadable', file=sys.stderr)
        return 2
    output, status = check_line(data)
    sys.stdout.write(output)
    return status


if __name__ == '__main__':
    sys.exit(main())
