# Ciberseguridad — UNIMINUTO

Repositorio de las actividades del curso de Seguridad en el Desarrollo de
Software. Cada carpeta corresponde a una actividad del periodo.

**Autor:** Juan
**Programa:** Ingeniería de Software — UNIMINUTO

---

## 01 — Criptografía: aseguramiento de la integridad de datos (Caso State Safe Bank)

Solución en Python que demuestra tres capas criptográficas para asegurar la
integridad de un registro de transacción bancaria, según los requisitos del
caso State Safe Bank.

### Capas implementadas

1. **SHA-256** — función hash que detecta cualquier alteración del dato.
2. **HMAC-SHA256** — añade una clave secreta; detecta alteraciones
   maliciosas, no solo accidentales.
3. **Ed25519** — firma digital que aporta integridad, autenticación y no
   repudio. Se eligió sobre RSA por su mayor rendimiento y menor tamaño de
   clave, alineado con el requisito de eficiencia del caso.

El script incluye una prueba de manipulación: altera el monto de la
transacción y verifica que las tres capas detectan el cambio.

### ¿Por qué hay dos versiones?

- **`integridad_statesafe.py`** — Primera versión, de estructura lineal.
  Todo el flujo se ejecuta de arriba abajo en un solo bloque. Sirve para
  seguir la lógica paso a paso de forma directa.

- **`integridad_statesafe_v2.py`** — Versión refactorizada. La lógica se
  separó en funciones reutilizables (`calcular_sha256`, `calcular_hmac`,
  `verificar_firma`, etc.), aislando el cálculo de la presentación. Cada
  función calcula y devuelve un valor; la impresión vive aparte en `main()`.
  Esta versión aplica el principio de separación de responsabilidades y es
  más fácil de reutilizar y mantener.

Se conservan ambas de forma intencional para documentar la evolución del
código: de una solución funcional pero acoplada, a una modular y
profesional. Ambas producen exactamente la misma salida y los mismos
resultados criptográficos.

### Cómo correrlo

Requiere Python 3.12 o superior y la librería `cryptography`:

```bash
cd 01-criptografia-statesafe
uv venv
source .venv/bin/activate
uv pip install cryptography
python integridad_statesafe_v2.py
```

---

## 02 — Login seguro con validación, consulta parametrizada y JWT

Servidor de login en Node.js (Express 5 + MySQL) en `02-validacion-login/jwt-auth/`.

- **Validación de entrada** con `express-validator` sobre `usuario` y `password`
  antes de tocar la base de datos.
- **Consulta parametrizada** (`SELECT * FROM usuarios WHERE usuario = ?`), que
  evita la inyección SQL.
- **Contraseñas con bcrypt**: `registerUser.js` crea un usuario de prueba con el
  hash (10 rondas) y el login compara con `bcrypt.compare`.
- **JWT**: un login correcto devuelve un token firmado que expira en 1 hora;
  `GET /api/perfil` solo responde con un token válido.
- `index.html` es el formulario de login que consume la API.

Para correrlo hace falta un MySQL local con la base `biblioteca` y la tabla
`usuarios` (`usuario`, `password`):

```bash
cd 02-validacion-login/jwt-auth
npm install
node registerUser.js   # crea el usuario de prueba
npm run dev            # servidor en http://localhost:3001
```

La clave para firmar los JWT está en el código por tratarse de un ejercicio;
como dice el comentario en `app.js`, en producción debe venir de una variable
de entorno.

---

## 04 — Hashing unidireccional de contraseñas con bcrypt (caso Trustworthy Bank)

`04-hashing-trustworthy/hashing_passwords.py` muestra el flujo completo de
almacenar y verificar una contraseña:

- `registrar()` genera una sal aleatoria con `bcrypt.gensalt(rounds=12)`
  (2^12 iteraciones) y devuelve el hash que se guardaría.
- `verificar()` compara una contraseña con el hash usando `bcrypt.checkpw`.
- Al ejecutarlo imprime el hash y el resultado de un login correcto y uno
  incorrecto.

```bash
pip install bcrypt
python 04-hashing-trustworthy/hashing_passwords.py
```

La actividad 03 no está en este repositorio.
