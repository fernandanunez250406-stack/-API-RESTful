const express = require('express');
const fs = require('fs').promises;
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
const PORT = 3000;
const SECRET_KEY = "clave_secreta_para_token";

app.use(express.json());

// --- FUNCIONES ASINCRÓNICAS PARA MANEJO DE ARCHIVOS (fs.promises) ---
const leerData = async (archivo) => {
    try {
        const contenido = await fs.readFile(archivo, 'utf-8');
        return JSON.parse(contenido);
    } catch (error) {
        return [];
    }
};

const escribirData = async (archivo, datos) => {
    await fs.writeFile(archivo, JSON.stringify(datos, null, 2));
};

// --- MIDDLEWARE DE AUTENTICACIÓN ---
const protegerRuta = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) return res.status(401).json({ error: 'Acceso denegado, se requiere token' });

    try {
        const verificado = jwt.verify(token, SECRET_KEY);
        req.usuario = verificado;
        next();
    } catch (error) {
        res.status(403).json({ error: 'Token no válido o expirado' });
    }
};

// --- RUTAS DE USUARIOS ---

// Registro
app.post('/register', async (req, res, next) => {
    try {
        const { username, password } = req.body;
        const usuarios = await leerData('usuarios.json');
        
        const salt = await bcrypt.genSalt(10);
        const passwordHashed = await bcrypt.hash(password, salt);
        
        const nuevoUsuario = { id: Date.now(), username, password: passwordHashed };
        usuarios.push(nuevoUsuario);
        
        await escribirData('usuarios.json', usuarios);
        res.status(201).json({ mensaje: 'Usuario registrado con éxito' });
    } catch (error) { next(error); }
});

// Login
app.post('/login', async (req, res, next) => {
    try {
        const { username, password } = req.body;
        const usuarios = await leerData('usuarios.json');
        const usuario = usuarios.find(u => u.username === username);

        if (!usuario) return res.status(404).json({ error: 'Usuario no encontrado' });

        const passValido = await bcrypt.compare(password, usuario.password);
        if (!passValido) return res.status(401).json({ error: 'Contraseña incorrecta' });

        const token = jwt.sign({ id: usuario.id, user: usuario.username }, SECRET_KEY, { expiresIn: '1h' });
        res.json({ token });
    } catch (error) { next(error); }
});

// --- RUTAS DE TAREAS (CRUD) ---

// GET: Ver todas las tareas (Protegida)
app.get('/tareas', protegerRuta, async (req, res, next) => {
    try {
        const tareas = await leerData('tareas.json');
        res.json(tareas);
    } catch (error) { next(error); }
});

// POST: Crear tarea (Protegida)
app.post('/tareas', protegerRuta, async (req, res, next) => {
    try {
        const { titulo, descripcion } = req.body;
        const tareas = await leerData('tareas.json');
        
        const nuevaTarea = { id: Date.now(), titulo, descripcion };
        tareas.push(nuevaTarea);
        
        await escribirData('tareas.json', tareas);
        res.status(201).json(nuevaTarea);
    } catch (error) { next(error); }
});

// PUT: Actualizar tarea por ID (Protegida)
app.put('/tareas/:id', protegerRuta, async (req, res, next) => {
    try {
        const { id } = req.params;
        const { titulo, descripcion } = req.body;
        let tareas = await leerData('tareas.json');

        const indice = tareas.findIndex(t => t.id == id);
        if (indice === -1) return res.status(404).json({ error: 'Tarea no encontrada' });

        tareas[indice] = { ...tareas[indice], titulo, descripcion };
        await escribirData('tareas.json', tareas);
        
        res.json({ mensaje: 'Tarea actualizada', tarea: tareas[indice] });
    } catch (error) { next(error); }
});

// DELETE: Eliminar tarea (Protegida)
app.delete('/tareas/:id', protegerRuta, async (req, res, next) => {
    try {
        const { id } = req.params;
        let tareas = await leerData('tareas.json');
        
        const nuevasTareas = tareas.filter(t => t.id != id);
        await escribirData('tareas.json', nuevasTareas);
        
        res.json({ mensaje: 'Tarea eliminada' });
    } catch (error) { next(error); }
});

// --- MIDDLEWARE DE MANEJO DE ERRORES ---
app.use((err, req, res, next) => {
    console.error(err.stack);
    res.status(500).json({ status: 500, error: 'Error interno del servidor' });
});

app.listen(PORT, () => {
    console.log(`Servidor iniciado en http://localhost:${PORT}`);
});