import { describe, it, expect } from 'vitest';
import { redactSecrets } from './llm-agent.js';
const S='zQ7wE2rT5yU8iO1pA4sD6fG9hJ0kL3xC';
const gone=(o:string)=>expect(o).not.toContain(S);

describe('R3-1 sequence items 2..n',()=>{
  it('key-shaped mapping item',()=>gone(redactSecrets(`password:\n- name: primary\n- value: ${S}\n`)));
  it('seq of mappings, secret in 2nd',()=>gone(redactSecrets(`api_keys:\n- id: k1\n  value: aB3k\n- id: k2\n  value: ${S}\n`)));
  it('docker-compose secrets long form',()=>gone(redactSecrets(`secrets:\n- source: db\n  target: x\n- source: api\n  target: ${S}\n`)));
  it('base64 items with = padding',()=>gone(redactSecrets(`password:\n- aB3k\n- ${S}=\n`)));
});
describe('R3-2 YAML header, indicator before chomp',()=>{
  for (const h of ['|2-','|2+','>2-','|-2','|','>'])
    it(`header ${h}`,()=>gone(redactSecrets(`password: ${h}\n  ${S}\n`)));
});
describe('R3-3 quoted keys',()=>{
  it('double-quoted block',()=>gone(redactSecrets(`"password": |\n  ${S}\n`)));
  it('single-quoted block',()=>gone(redactSecrets(`'password': |\n  ${S}\n`)));
  it('double-quoted sequence',()=>gone(redactSecrets(`"password":\n- ${S}\n`)));
  it('quoted api_key',()=>gone(redactSecrets(`"api_key": |\n  ${S}\n`)));
});
describe('R3-4 sequence-item key',()=>{
  it('- password: seq',()=>gone(redactSecrets(`- password:\n  - ${S}\n`)));
  it('indented - password: seq',()=>gone(redactSecrets(`  - password:\n    - ${S}\n`)));
});
describe('R3-5 heredoc must not fire on shift/stream operators',()=>{
  const keep=(src:string)=>{const o=redactSecrets(src);expect(o).toBe(src);};
  it('C++ stream',()=>keep('void log(){ std::cout << authToken << std::endl; }\nint x = 1;\nint y = 2;\n'));
  it('Ruby append',()=>keep('tokens << value\nputs "next"\n'));
  it('Java shift',()=>keep('int h = passwordHash << offset;\nreturn h;\n'));
  it('Python shift',()=>keep('mask = salt << shiftBits\nprint(mask)\n'));
  it('real heredoc STILL redacts',()=>gone(redactSecrets(`read -r PASSWORD <<EOF\n${S}\nEOF\n`)));
  it('PASSWORD=$(cat <<EOF still redacts',()=>gone(redactSecrets(`PASSWORD=$(cat <<EOF\n${S}\nEOF\n)\n`)));
});
describe('R3-6 blank-lookahead must not release plain secret material',()=>{
  it('no key shape after blank',()=>gone(redactSecrets(`password: |\n  a\n\n${S}\n`)));
  it('pure base64 after blank',()=>gone(redactSecrets(`password: |\n  a\n\n${S}==\n`)));
  it('genuine table after blank is still preserved',()=>{
    const o=redactSecrets(`signing_key: |\n    rotate\n\n| entry | desc |\n|---|---|\n| a | b |\n`);
    expect(o).toContain('| entry | desc |');
    expect(o).toContain('| a | b |');
  });
});
