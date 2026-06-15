import express from 'express';
import mysql from 'mysql2';
import cors from 'cors';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import path from 'path';
import { body, validationResult } from 'express-validator';

const app = express();
const port = 3001;

app.use(cors());
app.use(express.json());
const __dirname = path.resolve();
app.use(express.static(__dirname));

// Clave secreta para firmar los JWT.
// En produccion debe vivir en una variable de entorno, NO en el codigo.
const JWT_SECRET = 'clave_secreta_biblioteca_2026';

// Conexion a la base de datos MySQL
const db = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: '',
  database: 'biblioteca'
});

db.connect((err) => {
  if (err) {
    console.error('Error conectando a la base de datos:', err.message);
    return;
  }
  console.log('Conectado a la base de datos MySQL.');
});

// ----------------------------------------------------------------------
// RUTA DE LOGIN con validacion de entradas, consulta parametrizada,
// verificacion de hash bcrypt y generacion de JWT.
// ----------------------------------------------------------------------
app.post(
  '/api/login',
  // 1) VALIDACION DE ENTRADAS (server-side)
  [
    body('usuario')
      .trim()
      .notEmpty().withMessage('El usuario es obligatorio')
      .isLength({ min: 3, max: 50 }).withMessage('El usuario debe tener entre 3 y 50 caracteres')
      .matches(/^[a-zA-Z0-9_]+$/).withMessage('El usuario solo admite letras, numeros y guion bajo'),
    body('password')
      .notEmpty().withMessage('La contrasena es obligatoria')
      .isLength({ min: 6 }).withMessage('La contrasena debe tener al menos 6 caracteres'),
  ],
  (req, res) => {
    // Si la validacion encontro errores, se rechaza la peticion
    const errores = validationResult(req);
    if (!errores.isEmpty()) {
      return res.status(400).json({ errores: errores.array() });
    }

    const { usuario, password } = req.body;

    // 2) CONSULTA PARAMETRIZADA (el '?' separa datos de codigo SQL)
    const query = 'SELECT * FROM usuarios WHERE usuario = ?';
    db.query(query, [usuario], (err, results) => {
      if (err) {
        return res.status(500).json({ error: err.message });
      }
      if (results.length === 0) {
        return res.status(401).json({ message: 'Usuario o contrasena incorrectos' });
      }

      const user = results[0];

      // 3) VERIFICACION DEL HASH BCRYPT (no se compara texto plano)
      bcrypt.compare(password, user.password, (err, esValido) => {
        if (err) {
          return res.status(500).json({ error: 'Error al verificar la contrasena' });
        }
        if (!esValido) {
          return res.status(401).json({ message: 'Usuario o contrasena incorrectos' });
        }

        // 4) GENERACION DEL JWT al autenticar correctamente
        const token = jwt.sign(
          { id: user.id, usuario: user.usuario },  // datos (payload)
          JWT_SECRET,                                // clave para firmar
          { expiresIn: '1h' }                        // el token expira en 1 hora
        );

        res.json({ message: 'Login exitoso', token });
      });
    });
  }
);

// ----------------------------------------------------------------------
// RUTA PROTEGIDA: solo accesible con un JWT valido.
// Demuestra para que sirve el token despues del login.
// ----------------------------------------------------------------------
app.get('/api/perfil', (req, res) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // formato: "Bearer <token>"

  if (!token) {
    return res.status(401).json({ message: 'Token no proporcionado' });
  }

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(403).json({ message: 'Token invalido o expirado' });
    }
    res.json({ message: `Bienvenido ${decoded.usuario}`, usuario: decoded });
  });
});

app.listen(port, () => {
  console.log(`Servidor escuchando en el puerto ${port}`);
});