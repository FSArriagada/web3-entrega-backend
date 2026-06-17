require("dotenv").config();

const express = require("express");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const https = require("https");
const http = require("http");
const fs = require("fs");
const path = require("path");
const morgan = require("morgan");
const rateLimit = require("express-rate-limit");
const { body, validationResult } = require("express-validator");
const sanitizeHtml = require("sanitize-html");

const app = express();

const HTTP_PORT = process.env.HTTP_PORT || 3000;
const HTTPS_PORT = process.env.HTTPS_PORT || 3001;
const SECRET_KEY = process.env.JWT_SECRET || "secretkey";

/* USUARIOS */

const users = [
  { id: 1, username: "admin", password: "1234", role: "admin" },
  { id: 2, username: "manager", password: "1234", role: "manager" },
  { id: 3, username: "employee", password: "1234", role: "employee" }
];

/* TASKS */

let tasks = [
  {
    id: 1,
    title: "Primera tarea",
    description: "Ejemplo inicial",
    owner: "employee",
    comments: []
  }
];

/* CORS */

const cors_options = {
  origin: [
    "https://localhost:3001",
    "http://localhost:8080",
    "http://localhost:5500"
  ],
  methods: ["GET", "POST", "PUT", "DELETE"],
  allowedHeaders: ["Content-Type", "Authorization"],
  credentials: true
};

app.use(cors(cors_options));

app.use(express.json({ limit: "10kb" }));

/* LOGS */

const accessLogStream = fs.createWriteStream(
  path.join(__dirname, "access.log"),
  { flags: "a" }
);

app.use(morgan("combined"));
app.use(morgan("combined", { stream: accessLogStream }));

/* CSP */

app.use((req, res, next) => {
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; " +
    "script-src 'self' https://cdnjs.cloudflare.com; " +
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; " +
    "font-src 'self' https://fonts.gstatic.com; " +
    "connect-src 'self' https://localhost:3001; " +
    "img-src 'self' data:; " +
    "object-src 'none'; " +
    "base-uri 'self'"
  );
  next();
});

/* FRONTEND */

app.get("/", (req, res) => {
  res.json({
    message: "API Backend Web 3 funcionando correctamente",
    endpoints: ["/login", "/profile", "/admin", "/manager", "/tasks"]
  });
});

/* RATE LIMITING */

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  message: "Demasiadas solicitudes, intente mas tarde"
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: "Demasiados intentos de login, intente mas tarde"
});

app.use("/limitado", limiter);
app.use("/tasks", limiter);
app.use("/login", loginLimiter);

app.get("/limitado", (req, res) => {
  res.json({ titulo: "soy un endpoint limitado" });
});

app.get("/api/status", (req, res) => {
  res.json({ message: "API funcionando correctamente en HTTPS" });
});

app.get("/info", (req, res) => {
  const titulo = "PAGINA DE PRUEBA";
  res.json({ titulo });
});

/* SANITIZACIÓN */

app.post(
  "/sanitizado",
  body("comment").isString().trim(),
  (req, res) => {
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const safeComment = sanitizeHtml(req.body.comment);

    res.json({
      message: "Comentario Seguro",
      safeComment
    });
  }
);

app.post(
  "/sinsanitizar",
  body("comment").isString().trim(),
  (req, res) => {
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const comment = req.body.comment;

    res.json({
      message: "Comentario Sin Filtro",
      comment
    });
  }
);

/* VALIDACIÓN MANUAL */

app.post("/validarcaracteres", (req, res) => {
  const query = String(req.body.query || "").trim();

  if (!/^[a-zA-Z0-9\s]+$/.test(query)) {
    return res.status(400).json({ error: "Entrada Invalida" });
  }

  res.json({
    message: "Entrada Valida",
    query
  });
});

/* MIDDLEWARE JWT */

const verifyToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];

  if (!authHeader) {
    return res.status(403).json({ message: "Token requerido" });
  }

  if (!authHeader.startsWith("Bearer ")) {
    return res.status(403).json({ message: "Formato de token inválido" });
  }

  const token = authHeader.split(" ")[1];

  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    if (err) {
      return res.status(401).json({ message: "Token inválido o expirado" });
    }

    req.user = decoded;
    next();
  });
};

/* MIDDLEWARE RBAC */

const authorizeRole = (roles) => {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: "Acceso no autorizado" });
    }

    next();
  };
};

/* LOGIN */

app.post(
  "/login",
  body("username").isString().trim().notEmpty(),
  body("password").isString().trim().notEmpty(),
  (req, res) => {
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const username = sanitizeHtml(req.body.username);
    const password = sanitizeHtml(req.body.password);

    const user = users.find(
      (u) => u.username === username && u.password === password
    );

    if (!user) {
      return res.status(401).json({ error: "Usuario o clave invalida" });
    }

    const token = jwt.sign(
      {
        id: user.id,
        username: user.username,
        role: user.role
      },
      SECRET_KEY,
      {
        expiresIn: "1h"
      }
    );

    res.json({ token });
  }
);

/* RUTAS PROTEGIDAS */

app.get("/admin", verifyToken, authorizeRole(["admin"]), (req, res) => {
  res.json({ message: "Bienvenido, administrador" });
});

app.get(
  "/manager",
  verifyToken,
  authorizeRole(["manager", "admin"]),
  (req, res) => {
    res.json({
      message: `Bienvenido, ${req.user.username} al endpoint de gerente`
    });
  }
);

app.get("/profile", verifyToken, (req, res) => {
  res.json({
    message: `Hola ${req.user.username}, este es tu perfil`,
    user: {
      id: req.user.id,
      username: req.user.username,
      role: req.user.role
    }
  });
});

/* OBTENER TAREAS */

app.get("/tasks", verifyToken, (req, res) => {
  if (req.user.role === "admin" || req.user.role === "manager") {
    return res.json(tasks);
  }

  const userTasks = tasks.filter((t) => t.owner === req.user.username);

  res.json(userTasks);
});

/* CREAR TAREA */

app.post(
  "/tasks",
  verifyToken,
  authorizeRole(["admin", "manager"]),
  body("title").isString().trim().notEmpty(),
  body("description").isString().trim().notEmpty(),
  (req, res) => {
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const safeTitle = sanitizeHtml(req.body.title);
    const safeDescription = sanitizeHtml(req.body.description);

    const newTask = {
      id: tasks.length + 1,
      title: safeTitle,
      description: safeDescription,
      owner: req.user.username,
      comments: []
    };

    tasks.push(newTask);

    res.status(201).json(newTask);
  }
);

/* EDITAR TAREA */

app.put(
  "/tasks/:id",
  verifyToken,
  authorizeRole(["admin", "manager"]),
  body("title").optional().isString().trim(),
  body("description").optional().isString().trim(),
  (req, res) => {
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const task = tasks.find((t) => t.id === Number(req.params.id));

    if (!task) {
      return res.status(404).json({ error: "Tarea no encontrada" });
    }

    if (req.body.title) {
      task.title = sanitizeHtml(req.body.title);
    }

    if (req.body.description) {
      task.description = sanitizeHtml(req.body.description);
    }

    res.json(task);
  }
);

/* ELIMINAR TAREA */

app.delete(
  "/tasks/:id",
  verifyToken,
  authorizeRole(["admin"]),
  (req, res) => {
    const taskExists = tasks.some((t) => t.id === Number(req.params.id));

    if (!taskExists) {
      return res.status(404).json({ error: "Tarea no encontrada" });
    }

    tasks = tasks.filter((t) => t.id !== Number(req.params.id));

    res.json({ message: "Tarea eliminada" });
  }
);

/* COMENTARIOS */

app.post(
  "/tasks/:id/comments",
  verifyToken,
  body("comment").isString().trim().notEmpty(),
  (req, res) => {
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const task = tasks.find((t) => t.id === Number(req.params.id));

    if (!task) {
      return res.status(404).json({ error: "Tarea no encontrada" });
    }

    const safeComment = sanitizeHtml(req.body.comment);

    task.comments.push({
      user: req.user.username,
      comment: safeComment
    });

    res.json(task);
  }
);

/* BUSCAR TAREAS */

app.post(
  "/tasks/search",
  verifyToken,
  body("query").isString().trim().notEmpty(),
  (req, res) => {
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const query = sanitizeHtml(req.body.query).trim();

    if (!/^[a-zA-Z0-9\s]+$/.test(query)) {
      return res.status(400).json({ error: "Entrada Invalida" });
    }

    const visibleTasks =
      req.user.role === "admin" || req.user.role === "manager"
        ? tasks
        : tasks.filter((t) => t.owner === req.user.username);

    const results = visibleTasks.filter((t) =>
      t.title.toLowerCase().includes(query.toLowerCase())
    );

    res.json(results);
  }
);

/* LOGOUT */

app.post("/logout", (req, res) => {
  res.json({ message: "Logout exitoso. El cliente debe eliminar el token." });
});

/* RUTA NO ENCONTRADA */

app.use((req, res) => {
  res.status(404).json({ error: "Ruta no encontrada" });
});

/* ERRORES */

app.use((err, req, res, next) => {
  console.error(err);

  res.status(500).json({ error: "Error interno del servidor" });
});

/* HTTPS */

const options = {
  key: fs.readFileSync(path.join(__dirname, "server.key")),
  cert: fs.readFileSync(path.join(__dirname, "server.cert"))
};

http
  .createServer((req, res) => {
    res.writeHead(301, {
      Location: `https://localhost:${HTTPS_PORT}${req.url}`
    });

    res.end();
  })
  .listen(HTTP_PORT, () => {
    console.log(
      `Servidor HTTP en http://localhost:${HTTP_PORT} redirigiendo a HTTPS`
    );
  });

https.createServer(options, app).listen(HTTPS_PORT, () => {
  console.log(`Servidor HTTPS corriendo en https://localhost:${HTTPS_PORT}`);
});