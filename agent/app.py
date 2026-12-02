import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path


_DB_PATH = Path(__file__).with_name("banco_de_dados.db")
_HASH_ALGORITHM = "pbkdf2_sha256"
_HASH_ITERATIONS = 600_000
_SALT_BYTES = 16
_MAX_USERNAME_LENGTH = 254
_MAX_PASSWORD_LENGTH = 1024


def gerar_hash_senha(senha: str) -> str:
    """Gera um hash PBKDF2 para armazenar em usuarios.password_hash."""
    if not isinstance(senha, str) or not senha or len(senha) > _MAX_PASSWORD_LENGTH:
        raise ValueError("A senha deve ser uma string não vazia de até 1024 caracteres.")

    salt = secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _HASH_ITERATIONS
    )
    return f"{_HASH_ALGORITHM}${_HASH_ITERATIONS}${salt.hex()}${digest.hex()}"


def _verificar_hash_senha(senha: str, hash_armazenado: str) -> bool:
    if not isinstance(hash_armazenado, str) or len(hash_armazenado) > 128:
        return False

    try:
        algoritmo, iteracoes, salt_hex, digest_hex = hash_armazenado.split("$")
        salt = bytes.fromhex(salt_hex)
        digest_armazenado = bytes.fromhex(digest_hex)
        iteracoes = int(iteracoes)
    except (AttributeError, TypeError, ValueError):
        return False

    if (
        algoritmo != _HASH_ALGORITHM
        or iteracoes != _HASH_ITERATIONS
        or len(salt) != _SALT_BYTES
        or len(digest_armazenado) != hashlib.sha256().digest_size
    ):
        return False

    digest_calculado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, iteracoes
    )
    return hmac.compare_digest(digest_calculado, digest_armazenado)


def fazer_login(usuario: str, senha: str, caminho_banco: str | Path = _DB_PATH) -> str:
    """Autentica usando SQL parametrizado e hashes de senha PBKDF2.

    O banco deve ter a tabela usuarios(username, password_hash). Senhas em
    texto puro não são aceitas; migre-as para hashes antes de usar esta função.
    """
    if (
        not isinstance(usuario, str)
        or not usuario
        or len(usuario) > _MAX_USERNAME_LENGTH
        or not isinstance(senha, str)
        or not senha
        or len(senha) > _MAX_PASSWORD_LENGTH
    ):
        return "Acesso Negado!"

    try:
        with closing(sqlite3.connect(caminho_banco)) as conexao:
            resultado = conexao.execute(
                "SELECT password_hash FROM usuarios WHERE username = ? LIMIT 1",
                (usuario,),
            ).fetchone()
    except sqlite3.Error:
        # Falha fechada sem expor detalhes internos do banco ao cliente.
        return "Acesso Negado!"

    if resultado is None:
        return "Acesso Negado!"

    if _verificar_hash_senha(senha, resultado[0]):
        return "Acesso Liberado!"
    return "Acesso Negado!"