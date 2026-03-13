const express = require('express')
const jwt = require('jsonwebtoken')
const bcrypt = require('bcryptjs')
const multer = require('multer')
const { v4: uuidv4 } = require('uuid')
const fs = require('fs')
const path = require('path')
const cors = require("cors")

const app = express()
const PORT = 3000
const JWT_SECRET = 'cards_secret_key_change_in_production'

const USERS_FILE = path.join(__dirname, 'data', 'users.json')
const CARDS_FILE = path.join(__dirname, 'data', 'cards.json')
const UPLOADS_DIR = path.join(__dirname, 'uploads')

app.use(cors({
    "origin": "*"
}))
app.use(express.json())
app.use((req, res, next) => {
    console.log(req.ip + " - " + req.method + " - " + req.path)
    next()
});
app.use((req, res, next) => {
    const originalSend = res.send;
    res.send = function (body) {
        console.log("peticion saliente hacia: " + req.ip);
        originalSend.call(this, body)
    };
    next();
});
app.use('/uploads', express.static(UPLOADS_DIR))

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, UPLOADS_DIR),
    filename: (req, file, cb) => {
        const ext = path.extname(file.originalname) || '.jpg'
        cb(null, `${uuidv4()}${ext}`)
    }
})

const upload = multer({
    storage,
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const allowed = ['image/jpeg', 'image/png', 'image/webp']
        allowed.includes(file.mimetype) ? cb(null, true) : cb(new Error('Tipo de archivo no permitido'))
    }
})

const readJson = (file) => {
    try {
        return JSON.parse(fs.readFileSync(file, 'utf8'))
    } catch {
        return []
    }
}

const writeJson = (file, data) => {
    fs.writeFileSync(file, JSON.stringify(data, null, 2))
}

const authMiddleware = (req, res, next) => {
    const header = req.headers['authorization']
    if (!header || !header.startsWith('Bearer ')) {
        return res.status(401).json({ message: 'Token requerido' })
    }
    const token = header.split(' ')[1]
    try {
        req.user = jwt.verify(token, JWT_SECRET)
        next()
    } catch {
        return res.status(401).json({ message: 'Token inválido o expirado' })
    }
}

const buildImageUrl = (req, filename) =>
    `${req.protocol}://${req.get('host')}/uploads/${filename}`

app.post('/register', async (req, res) => {
    const { username, password } = req.body
    if (!username || !password) {
        return res.status(400).json({ message: 'Usuario y contraseña requeridos' })
    }

    const users = readJson(USERS_FILE)
    if (users.find(u => u.username === username)) {
        return res.status(400).json({ message: 'El usuario ya existe' })
    }

    const hashed = await bcrypt.hash(password, 10)
    const newUser = { id: Date.now(), username, password: hashed }
    users.push(newUser)
    writeJson(USERS_FILE, users)

    const token = jwt.sign({ id: newUser.id, username }, JWT_SECRET, { expiresIn: '7d' })
    res.json({ id: newUser.id, username, token, message: null })
})

app.post('/login', async (req, res) => {
    const { username, password } = req.body
    if (!username || !password) {
        return res.status(400).json({ message: 'Usuario y contraseña requeridos' })
    }

    const users = readJson(USERS_FILE)
    const user = users.find(u => u.username === username)
    if (!user) {
        return res.status(401).json({ message: 'Credenciales inválidas' })
    }

    const valid = await bcrypt.compare(password, user.password)
    if (!valid) {
        return res.status(401).json({ message: 'Credenciales inválidas' })
    }

    const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '7d' })
    res.json({ id: user.id, username, token, message: null })
})

app.post('/validate/token', (req, res) => {
    const { token } = req.body
    if (!token) {
        return res.status(400).json({ message: 'Token requerido' })
    }
    try {
        const payload = jwt.verify(token, JWT_SECRET)
        const newToken = jwt.sign({ id: payload.id, username: payload.username }, JWT_SECRET, { expiresIn: '7d' })
        res.json({ username: payload.username, token: newToken, message: null })
    } catch {
        res.status(401).json({ message: 'Token inválido o expirado' })
    }
})

app.get('/cards', authMiddleware, (req, res) => {
    const cards = readJson(CARDS_FILE)
    const userCards = cards.filter(c => c.userId === req.user.id)
    res.json(userCards)
})

app.post('/cards', authMiddleware, (req, res) => {
    const { userId, title, description, createdAt, imageUrl } = req.body
    if (!title) {
        return res.status(400).json({ message: 'El título es requerido' })
    }

    const cards = readJson(CARDS_FILE)
    const newCard = {
        id: Date.now(),
        userId: req.user.id,
        title,
        description: description || '',
        createdAt: createdAt || Date.now(),
        imageUrl: imageUrl || ''
    }
    cards.push(newCard)
    writeJson(CARDS_FILE, cards)
    res.status(201).json(newCard)
})

app.put('/cards', authMiddleware, (req, res) => {
    const { id, title, description, imageUrl } = req.body
    if (!id) {
        return res.status(400).json({ message: 'ID requerido' })
    }

    const cards = readJson(CARDS_FILE)
    const index = cards.findIndex(c => c.id === id && c.userId === req.user.id)
    if (index === -1) {
        return res.status(404).json({ message: 'Carta no encontrada' })
    }

    cards[index] = {
        ...cards[index],
        title: title ?? cards[index].title,
        description: description ?? cards[index].description,
        imageUrl: imageUrl ?? cards[index].imageUrl
    }
    writeJson(CARDS_FILE, cards)
    res.json({ message: null })
})

app.delete('/cards', authMiddleware, (req, res) => {
    const { id } = req.body
    if (!id) {
        return res.status(400).json({ message: 'ID requerido' })
    }

    const cards = readJson(CARDS_FILE)
    const index = cards.findIndex(c => c.id === id && c.userId === req.user.id)
    if (index === -1) {
        return res.status(404).json({ message: 'Carta no encontrada' })
    }

    const [removed] = cards.splice(index, 1)
    writeJson(CARDS_FILE, cards)

    if (removed.imageUrl) {
        const filename = path.basename(removed.imageUrl)
        const filepath = path.join(UPLOADS_DIR, filename)
        if (fs.existsSync(filepath)) fs.unlinkSync(filepath)
    }

    res.json({ message: null })
})

app.post('/cards/image', authMiddleware, upload.single('image'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ message: 'Imagen requerida' })
    }
    const imageUrl = buildImageUrl(req, req.file.filename)
    res.status(201).json({ imageUrl })
})

app.use((err, req, res, next) => {
    if (err.code === 'LIMIT_FILE_SIZE') {
        return res.status(400).json({ message: 'La imagen supera el límite de 5MB' })
    }
    res.status(500).json({ message: err.message || 'Error interno del servidor' })
})

app.listen(PORT, "0.0.0.0", () => {
    console.log(`Cards API corriendo en http://localhost:${PORT}`)
})