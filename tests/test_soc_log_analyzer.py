import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from soc_log_analyzer import (  # noqa: E402
    analisar,
    carregar_eventos,
    detectar_forca_bruta,
    parse_linha,
)

DADOS = os.path.join(os.path.dirname(__file__), "..", "data",
                     "auth-exemplo.log")


def evento(minuto, usuario="admin", ip="203.0.113.10",
           resultado="failed"):
    base = datetime(2026, 12, 29, 8, 0, 0)
    return {"quando": base + timedelta(minutes=minuto),
            "usuario": usuario, "ip": ip, "resultado": resultado}


class TestParse(unittest.TestCase):
    def test_linha_valida(self):
        resultado = parse_linha(
            "2026-12-29T08:15:00 user=admin ip=203.0.113.10 result=failed")
        self.assertEqual(resultado["usuario"], "admin")
        self.assertEqual(resultado["ip"], "203.0.113.10")
        self.assertEqual(resultado["resultado"], "failed")

    def test_linha_invalida(self):
        self.assertIsNone(parse_linha("qualquer texto"))
        self.assertIsNone(parse_linha(
            "2026-12-29T08:15:00 user=admin ip=1.2.3.4 result=talvez"))


class TestForcaBruta(unittest.TestCase):
    def test_detecta_rajada_de_falhas(self):
        eventos = [evento(m) for m in (0, 1, 2, 3, 4, 5)]
        alertas = detectar_forca_bruta(eventos, limite=5, janela_minutos=10)
        self.assertEqual(len(alertas), 1)
        self.assertEqual(alertas[0]["ip"], "203.0.113.10")
        self.assertEqual(alertas[0]["falhas_na_janela"], 6)

    def test_falhas_espalhadas_nao_alertam(self):
        # 6 falhas, mas uma a cada 30 minutos: nunca 5 dentro de 10 min.
        eventos = [evento(m) for m in (0, 30, 60, 90, 120, 150)]
        alertas = detectar_forca_bruta(eventos, limite=5, janela_minutos=10)
        self.assertEqual(alertas, [])

    def test_sucesso_nao_conta_como_falha(self):
        eventos = [evento(m, resultado="success") for m in range(10)]
        self.assertEqual(detectar_forca_bruta(eventos), [])


class TestExemplo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        eventos, ignoradas = carregar_eventos(DADOS)
        cls.resumo = analisar(eventos, ignoradas)

    def test_totais(self):
        self.assertEqual(self.resumo["total_eventos"], 11)
        self.assertEqual(self.resumo["linhas_ignoradas"], 1)
        self.assertEqual(self.resumo["sucessos"], 3)
        self.assertEqual(self.resumo["falhas"], 8)

    def test_alerta_do_exemplo(self):
        alertas = self.resumo["alertas_forca_bruta"]
        self.assertEqual(len(alertas), 1)
        self.assertEqual(alertas[0]["ip"], "203.0.113.10")
        self.assertEqual(alertas[0]["falhas_na_janela"], 7)
        self.assertIn("admin", alertas[0]["usuarios_alvo"])

    def test_top_ips(self):
        self.assertEqual(
            self.resumo["top_ips_falha"]["203.0.113.10"], 7)


if __name__ == "__main__":
    unittest.main()
