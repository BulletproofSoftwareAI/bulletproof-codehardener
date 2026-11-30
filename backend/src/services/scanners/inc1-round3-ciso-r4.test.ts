import { describe, it, expect } from 'vitest';
import { redactSecrets } from './llm-agent.js';
import { cpuMs } from '../../../tests/helpers/timing.js';
const S='Zq7mKw3nRt9vBx2cPl5s';
const gone=(o:string)=>expect(o).not.toContain(S);
const keep=(src:string)=>expect(redactSecrets(src)).toBe(src);

describe('R4-1 terminator gate was fail-open',()=>{
  it('A1 unterminated heredoc',()=>gone(redactSecrets(`PASSWORD=<<EOF\n${S}\n`)));
  it('A4 PHP heredoc EOT;',()=>gone(redactSecrets(`<?php\n$password = <<<EOT\n${S}\nEOT;\n`)));
  it('A5 PHP nowdoc',()=>gone(redactSecrets(`<?php\n$password = <<<'EOT'\n${S}\nEOT;\n`)));
  it('A6 PHP heredoc as arg EOT);',()=>gone(redactSecrets(`$x = f($password = <<<EOT\n${S}\nEOT);\n`)));
  it('G2 ruby EOT terminator',()=>gone(redactSecrets(`password = <<~EOT\n${S}\nEOT\n`)));
});
describe('R4-2 key-before-<< gate was fail-open',()=>{
  it('A7 redirect target holds the key',()=>gone(redactSecrets(`cat <<EOF > .env.password\n${S}\nEOF\n`)));
  it('A8 id_rsa_private_key target',()=>gone(redactSecrets(`cat <<EOF > id_rsa_private_key\n${S}\nEOF\n`)));
  it('A9 tee /run/secrets/db_password',()=>gone(redactSecrets(`cat <<EOF | tee /run/secrets/db_password\n${S}\nEOF\n`)));
  it('NEW-2 cat <<-TOKEN',()=>gone(redactSecrets(`cat <<-TOKEN\n${S}\nTOKEN\n`)));
});
describe('R4 shift/stream operators must still be untouched',()=>{
  it('C++ spaced',()=>keep('void log(){ std::cout << authToken << std::endl; }\nint x = 1;\n'));
  it('C++ compact',()=>keep('out<<val;\nint y = 2;\n'));
  it('Ruby append',()=>keep('tokens << value\nputs "next"\n'));
  it('Ruby compact',()=>keep('arr<<item\nputs 1\n'));
  it('Java shift',()=>keep('int h = passwordHash << offset;\nreturn h;\n'));
  it('Java compact shift',()=>keep('h=h<<shift;\nreturn h;\n'));
});
describe('R4-4 must not be quadratic',()=>{
  it('16k heredoc-shaped lines complete fast',()=>{
    const src='password=<<AAAA\n'.repeat(16000);
    // CPU time: the wait for a CPU on a busy host is not the computation's cost.
    const ms=cpuMs(()=>redactSecrets(src));
    expect(ms, `took ${ms.toFixed(0)}ms CPU`).toBeLessThan(1500);
  });
  it('100KB compact C++ stays cheap',()=>{
    const src='out<<val;\n'.repeat(10000);
    const ms=cpuMs(()=>redactSecrets(src));
    expect(ms, `took ${ms.toFixed(0)}ms CPU`).toBeLessThan(500);
  });
});
