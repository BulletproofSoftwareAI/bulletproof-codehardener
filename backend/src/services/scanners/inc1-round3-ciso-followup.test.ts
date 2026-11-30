import { describe, it, expect } from 'vitest';
import { redactSecrets } from './llm-agent.js';
const S='Zq7mKw3nRt9vBx2c';
const B64='WnE3bUt3M25SdDl2QngyYw==';
const gone=(s:string,n=S)=>expect(s).not.toContain(n);
describe('NEW-1 zero-indent / same-indent YAML sequence',()=>{
  it('password: + same-indent sequence',()=>gone(redactSecrets(`password:\n- ${S}\n`)));
  it('api_keys: + same-indent sequence',()=>gone(redactSecrets(`api_keys:\n- ${S}\n`)));
  it('no space after dash',()=>gone(redactSecrets(`tokens:\n-${S}\n`)));
  it('indented sequence control still redacts',()=>gone(redactSecrets(`password:\n  - ${S}\n`)));
});
describe('NEW-2 fast-path heredoc bypass (valid bash)',()=>{
  it('read -r PASSWORD <<EOF',()=>gone(redactSecrets(`read -r PASSWORD <<EOF\n${S}\nEOF\n`)));
  it('mysql --password <<EOF',()=>gone(redactSecrets(`mysql --password <<EOF\n${S}\nEOF\n`)));
  it('my_secret <<~EOT',()=>gone(redactSecrets(`my_secret <<~EOT\n${S}\nEOT\n`)));
  it('PASSWORD=$(cat <<EOF ...)',()=>gone(redactSecrets(`PASSWORD=$(cat <<EOF\n${S}\nEOF\n)\n`)));
});
describe('NEW-3 structural-looking first body line must not terminate',()=>{
  it('base64 with = padding',()=>gone(redactSecrets(`password: |\n${B64}\n`),B64));
  it('bracketed blob',()=>gone(redactSecrets(`password: |\n[${S}]\n`)));
  it('hash-prefixed blob',()=>gone(redactSecrets(`password: |\n# ${S}\n`)));
  it('pipe-prefixed blob',()=>gone(redactSecrets(`password: |\n|${S}\n`)));
  it('key-shaped line then the secret',()=>gone(redactSecrets(`password: |\nfoo: bar\n${S}\n`)));
});
describe('NEW-4 no final newline is not added',()=>{
  it('LF block',()=>expect(redactSecrets(`password: |\n  ${S}`)).toBe('password: |\n  [REDACTED]'));
  it('CRLF block',()=>expect(redactSecrets(`password: |\r\n  ${S}`)).toBe('password: |\r\n  [REDACTED]'));
});
describe('regressions that must survive all of the above',()=>{
  it('R3-T17 sibling preserved',()=>{
    const o=redactSecrets(`db:\n  password: |\n    ${S}\n  host: dbhost\n`);
    gone(o); expect(o).toContain('host: dbhost');
  });
  it('R2-T26 non-secret key untouched',()=>{
    const i='description: |\n  hello world\n'; expect(redactSecrets(i)).toBe(i);
  });
});
