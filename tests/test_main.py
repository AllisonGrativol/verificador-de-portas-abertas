"""Testes do Verificador de Portas Abertas — sem rede externa.

Usa mocks, o modo simulado e um servidor TCP efêmero em localhost.
"""

import contextlib
import importlib.util
import io
import json
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

CAMINHO = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("portas_main", CAMINHO)
main_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main_mod)


class TestValidarHost(unittest.TestCase):
    def test_hosts_validos(self):
        self.assertEqual(main_mod.validar_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(main_mod.validar_host("LOCALHOST"), "localhost")
        self.assertEqual(main_mod.validar_host("https://meu-servidor.local/x"),
                         "meu-servidor.local")
        self.assertEqual(main_mod.validar_host("[::1]"), "::1")

    def test_hosts_invalidos(self):
        for ruim in ["", "host com espaco", "a..b", "-invalido", "host!"]:
            with self.assertRaises(ValueError):
                main_mod.validar_host(ruim)

    def test_eh_localhost(self):
        self.assertTrue(main_mod.eh_localhost("127.0.0.1"))
        self.assertTrue(main_mod.eh_localhost("localhost"))
        self.assertTrue(main_mod.eh_localhost("::1"))
        self.assertTrue(main_mod.eh_localhost("127.0.0.2"))
        self.assertFalse(main_mod.eh_localhost("192.168.0.10"))
        self.assertFalse(main_mod.eh_localhost("exemplo.com"))


class TestAnalisarPortas(unittest.TestCase):
    def test_lista_e_intervalo_sem_duplicados(self):
        self.assertEqual(main_mod.analisar_portas("443,22,80,8000-8002,80"),
                         [22, 80, 443, 8000, 8001, 8002])

    def test_portas_invalidas(self):
        for ruim in ["abc", "0", "65536", "9000-8000", "", "22,xyz"]:
            with self.assertRaises(ValueError):
                main_mod.analisar_portas(ruim)

    def test_limite_de_portas(self):
        with self.assertRaises(ValueError):
            main_mod.analisar_portas(f"1-{main_mod.MAX_PORTAS + 1}")


class TestVerificar(unittest.TestCase):
    def test_com_conector_falso_e_recomendacao(self):
        estados = {22: "aberta", 80: "fechada", 23: "aberta"}
        resultados = main_mod.verificar(
            "127.0.0.1", [22, 23, 80],
            conector=lambda host, porta, timeout: estados[porta])
        self.assertEqual([r["estado"] for r in resultados],
                         ["aberta", "aberta", "fechada"])
        self.assertEqual(resultados[0]["servico"], "ssh")
        self.assertIn("recomendacao", resultados[1])  # telnet
        self.assertNotIn("recomendacao", resultados[2])

    def test_porta_real_aberta_e_fechada_em_localhost(self):
        # Servidor efêmero em localhost: uma porta aberta de verdade.
        servidor = socket.socket()
        servidor.bind(("127.0.0.1", 0))
        servidor.listen(1)
        porta_aberta = servidor.getsockname()[1]
        # Outra porta efêmera liberada tende a estar fechada.
        temporario = socket.socket()
        temporario.bind(("127.0.0.1", 0))
        porta_fechada = temporario.getsockname()[1]
        temporario.close()
        try:
            self.assertEqual(
                main_mod.conectar_real("127.0.0.1", porta_aberta, 1.0),
                "aberta")
            self.assertEqual(
                main_mod.conectar_real("127.0.0.1", porta_fechada, 1.0),
                "fechada")
        finally:
            servidor.close()


class TestFormatos(unittest.TestCase):
    RESULTADOS = [
        {"porta": 22, "servico": "ssh", "estado": "aberta",
         "recomendacao": "use chave"},
        {"porta": 80, "servico": "http", "estado": "fechada"},
    ]

    def test_json(self):
        dados = json.loads(main_mod.formatar(
            self.RESULTADOS, "127.0.0.1", "json", True))
        self.assertEqual(dados["total_abertas"], 1)
        self.assertTrue(dados["simulado"])

    def test_csv_e_texto(self):
        csv_saida = main_mod.formatar(self.RESULTADOS, "127.0.0.1",
                                      "csv", False)
        self.assertIn("host,porta,servico,estado", csv_saida)
        self.assertIn("127.0.0.1,22,ssh,aberta", csv_saida)
        texto = main_mod.formatar(self.RESULTADOS, "127.0.0.1",
                                  "texto", False)
        self.assertIn("Portas abertas: 1", texto)
        self.assertIn("Recomendações:", texto)


class TestCliEticaESimulacao(unittest.TestCase):
    def rodar(self, argv):
        saida, erros = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(saida), \
                contextlib.redirect_stderr(erros):
            codigo = main_mod.main(argv)
        return codigo, saida.getvalue(), erros.getvalue()

    def test_recusa_host_externo_sem_autorizado(self):
        with mock.patch.object(sys.stdin, "isatty", return_value=False), \
                mock.patch.object(main_mod, "conectar_real") as conectar:
            codigo, _, erros = self.rodar(["192.168.0.10", "--portas", "80"])
        self.assertEqual(codigo, 2)
        self.assertIn("--autorizado", erros)
        conectar.assert_not_called()

    def test_localhost_permitido_sem_autorizado(self):
        servidor = socket.socket()
        servidor.bind(("127.0.0.1", 0))
        servidor.listen(1)
        porta = servidor.getsockname()[1]
        try:
            codigo, saida, _ = self.rodar(
                ["127.0.0.1", "--portas", str(porta)])
        finally:
            servidor.close()
        self.assertEqual(codigo, 0)
        self.assertIn("Portas abertas: 1", saida)

    def test_simular_nao_usa_rede(self):
        with mock.patch.object(socket, "socket") as sock:
            codigo, saida, _ = self.rodar(
                ["meu-servidor.local", "--simular", "--formato", "json"])
        self.assertEqual(codigo, 0)
        sock.assert_not_called()
        dados = json.loads(saida)
        abertas = [r["porta"] for r in dados["resultados"]
                   if r["estado"] == "aberta"]
        self.assertEqual(abertas, [22, 80, 443])

    def test_externo_autorizado_usa_conector(self):
        with mock.patch.object(main_mod, "conectar_real",
                               return_value="fechada") as conectar:
            codigo, saida, _ = self.rodar(
                ["meu-servidor.local", "--autorizado", "--portas", "22,80"])
        self.assertEqual(codigo, 0)
        self.assertEqual(conectar.call_count, 2)
        self.assertIn("Portas abertas: 0", saida)

    def test_erros_de_entrada(self):
        codigo, _, erros = self.rodar(["host invalido!", "--simular"])
        self.assertEqual(codigo, 2)
        self.assertIn("host inválido", erros)
        codigo, _, erros = self.rodar(
            ["127.0.0.1", "--portas", "99999"])
        self.assertEqual(codigo, 2)
        self.assertIn("1-65535", erros)
        codigo, _, erros = self.rodar(
            ["127.0.0.1", "--timeout", "99"])
        self.assertEqual(codigo, 2)
        self.assertIn("timeout", erros)


if __name__ == "__main__":
    unittest.main()
