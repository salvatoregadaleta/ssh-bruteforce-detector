import unittest

from detector import detect, parse


def fail(second, ip="203.0.113.5", user="root"):
    return (f"Jan 10 10:{second // 60:02}:{second % 60:02} srv sshd[1]: "
            f"Failed password for {user} from {ip} port 5000 ssh2")


class DetectorTest(unittest.TestCase):
    def test_soglia_raggiunta(self):
        alerts = detect([fail(i) for i in range(5)])
        self.assertEqual(alerts[0]["picco"], 5)

    def test_sotto_soglia(self):
        self.assertEqual(detect([fail(i) for i in range(4)]), [])

    def test_tentativi_diluiti(self):
        self.assertEqual(detect([fail(i * 30) for i in range(6)]), [])

    def test_ip_iniettato_nel_nome_utente(self):
        line = fail(0, user="invalid user x from 192.0.2.99 port 1 ssh2")
        self.assertEqual(parse(line)[1], "203.0.113.5")


if __name__ == "__main__":
    unittest.main()
