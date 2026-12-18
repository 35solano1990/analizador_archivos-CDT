import ctypes,unittest
from memory_lab import Lab, SIZE, parse, Edit

class LabTests(unittest.TestCase):
    def setUp(self):self.lab=Lab()
    def test_own_real_buffer(self):
        self.assertEqual(len(self.lab.snapshot()),SIZE)
        # La dirección corresponde a memoria propia; la lectura directa es solo para probarla.
        self.assertEqual(ctypes.c_uint32.from_address(self.lab.address("Contador A")).value,120)
        self.assertRaises(ValueError,self.lab.address,"ajena")
    def test_scan_refine(self):
        self.assertEqual(self.lab.scan("UInt32","Exacto","120"),["Contador A","Contador B"])
        self.lab.tick();self.assertEqual(self.lab.refine("Aumentó"),["Contador A"])
        self.assertEqual(self.lab.read("Contador A"),121)
        self.assertEqual(self.lab.read("Contador B"),120)
    def test_edit_undo_redo(self):
        p=self.lab.preview("Contador A","500");self.lab.apply(p)
        self.assertEqual(self.lab.read("Contador A"),500)
        self.lab.undo();self.assertEqual(self.lab.read("Contador A"),120)
        self.lab.redo();self.assertEqual(self.lab.read("Contador A"),500)
        self.lab.reset();self.assertEqual(self.lab.read("Contador A"),120)
    def test_stale(self):
        p=self.lab.preview("Contador A",123);self.lab.tick()
        self.assertRaises(ValueError,self.lab.apply,p)
    def test_bounds(self):
        for t,v in [("UInt8",256),("UInt32",-1),("Float32","nan"),("Float32","1e60")]:
            self.assertRaises(ValueError,parse,t,v)
        self.assertRaises(ValueError,self.lab.apply,Edit("Contador A",self.lab.raw("Contador A"),b"X"))
    def test_snapshots(self):
        self.lab.capture();self.assertEqual(self.lab.differences(),[])
        self.lab.tick();self.assertTrue(self.lab.differences())
        self.assertNotIn("address",str(self.lab.report()))
        self.lab.capture();self.assertEqual(self.lab.differences(),[])
if __name__=="__main__":unittest.main()
