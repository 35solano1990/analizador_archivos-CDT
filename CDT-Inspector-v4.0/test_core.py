import unittest, struct
from cdt_core import *
class Tests(unittest.TestCase):
    def setUp(self):
        self.raw=struct.pack("<I",8)+b"".join(struct.pack("<5I",i,1,2,3,4) for i in range(8))+b"HELLO WORLD!"
    def test_parse(self):self.assertEqual(len(initial(self.raw)),8)
    def test_edit(self):
        d=Document(self.raw)
        with self.assertRaises(ValueError):d.preview(4,b"\x01")
        with self.assertRaises(ValueError):d.preview(len(d.data),b"x")
        p=d.preview(8,encode("UInt32 LE","9"));d.apply(p)
        self.assertTrue(d.valid());self.assertEqual(d.original,self.raw);self.assertEqual(d.data[8],9)
        d.undo_one();self.assertEqual(d.data,self.raw);d.redo_one();self.assertEqual(d.data[8],9);d.restore();self.assertEqual(d.data,self.raw)
    def test_encode(self):
        self.assertEqual(encode("Hex","41 42"),b"AB")
        self.assertEqual(encode("ASCII","CAFE",4),b"CAFE")
        with self.assertRaises(ValueError):encode("ASCII","ABC",4)
        with self.assertRaises(ValueError):encode("UInt8","256")
        with self.assertRaises(ValueError):encode("Hex","AB1")
    def test_search(self):
        self.assertEqual(search(b"aaaa",b"aa"),(3,[0,1,2]))
        self.assertEqual(list(texts(b"\0HELLO\0",4,"hel")),[(1,"HELLO")])
    def test_analysis(self):
        a=analyze(self.raw)
        self.assertTrue(any(x["offset"]==4 and x["stride"]==20 and x["count"]==8 for x in a["candidates"]))
        self.assertEqual(analyze(b"")["entropy"],0)
        self.assertEqual(diff(b"abc",b"ab")[0],1)
if __name__=="__main__":unittest.main()
