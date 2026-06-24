import bcrypt

# --- Registro de una contraseña ---
def registrar(password: str) -> bytes:
    # gensalt() genera una sal aleatoria unica.
    # rounds define el factor de trabajo (hashing iterativo): 2^12 iteraciones.
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed

# --- Verificacion en el login ---
def verificar(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed)

if __name__ == '__main__':
    clave = 'Cuenta$Segura2026'
    almacenado = registrar(clave)
    print('Hash almacenado:', almacenado.decode())
    print('Login correcto:', verificar(clave, almacenado))
    print('Login incorrecto:', verificar('claveFalsa', almacenado))