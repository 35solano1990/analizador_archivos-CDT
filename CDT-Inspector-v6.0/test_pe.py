import struct,unittest
from pe_core import *

def fixture(bits=32):
 b=bytearray(0x600);b[:2]=b"MZ";struct.pack_into("<I",b,0x3c,0x80);b[0x80:0x84]=b"PE\0\0";o=0x98;size=224 if bits==32 else 240
 struct.pack_into("<HHIIIHH",b,0x84,0x14c if bits==32 else 0x8664,1,0,0,0,size,0x102)
 struct.pack_into("<H",b,o,0x10b if bits==32 else 0x20b);struct.pack_into("<I",b,o+16,0x1000)
 if bits==32:struct.pack_into("<I",b,o+28,0x400000)
 else:struct.pack_into("<Q",b,o+24,0x140000000)
 struct.pack_into("<I",b,o+60,0x200);struct.pack_into("<HH",b,o+68,3,0x140)
 struct.pack_into("<I",b,o+(92 if bits==32 else 108),16)
 p=o+size;b[p:p+8]=b".text\0\0\0";struct.pack_into("<IIII",b,p+8,0x300,0x1000,0x400,0x200);struct.pack_into("<I",b,p+36,0x60000020)
 b[0x200:0x203]=b"\x90\x90\xc3";b[0x220:0x22b]=b"HELLO WORLD"
 return b

class Tests(unittest.TestCase):
 def test_headers(self):
  for bits in [32,64]:
   p=PE(fixture(bits));self.assertEqual(p.bits,bits);self.assertEqual(p.entry,0x1000);self.assertEqual(len(p.sections),1);self.assertTrue(p.flags()["aslr_flag"])
   self.assertEqual(p.code_bytes(0x1000,3),b"\x90\x90\xc3")
   self.assertIn("RVA",p.disassemble(0x1000,3))
 def test_invalid(self):
  for b in [b"",b"MZ",fixture()[:100]]:
   self.assertRaises(PEError,PE,b)
  p=PE(fixture());self.assertRaises(PEError,p.rva_offset,0x9999);self.assertRaises(PEError,p.code_bytes,0x1000,1025)
 def test_strings(self):
  n,rows=scan_strings(fixture(),"hello",4);self.assertEqual(n,1);self.assertEqual(rows[0]["text"],"HELLO WORLD")
 def test_import(self):
  b=fixture();o=0x98;rv=0x1100;struct.pack_into("<II",b,o+96+8,rv,40)
  struct.pack_into("<IIIII",b,0x300,0x1150,0,0,0x1140,0x1150);b[0x340:0x34d]=b"kernel32.dll\0";struct.pack_into("<II",b,0x350,0x1160,0);b[0x360:0x36e]=b"\0\0OpenProcess\0"
  p=PE(b);self.assertEqual(p.imports[0]["functions"],["OpenProcess"]);self.assertIn("Acceso potencial",p.behavior())
 def test_report(self):
  p=PE(fixture());self.assertEqual(len(p.summary()["sha256"]),64);self.assertFalse(p.flags()["certificate_table_present"])
  self.assertIn("No es código fuente",p.behavior())
if __name__=="__main__":unittest.main()
