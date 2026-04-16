const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const app = express();
const PORT = 3000;

app.use(cors());
app.use(express.json());

const db = new sqlite3.Database('./aegis_database.db');

db.serialize(() => {
    // 1. Table users : Ajout de signingPublicKey
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        aegisID TEXT UNIQUE,
        pseudo TEXT UNIQUE,
        publicKey TEXT,
        signingPublicKey TEXT, 
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // 2. Table messages : Ajout des colonnes crypto détaillées
    db.run(`CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        recipientID TEXT,
        senderID TEXT,
        encryptedKey TEXT,
        encryptedMessage TEXT,
        iv TEXT,
        signature TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(recipientID) REFERENCES users(aegisID)
    )`);
});

// ==============================
// ROUTES
// ==============================

// Inscription
app.post('/register', (req, res) => {
    const { publicKey, signingPublicKey, pseudo } = req.body;

    if (!publicKey || !signingPublicKey || !pseudo) {
        return res.status(400).json({ success: false, message: "Données manquantes" });
    }

    db.get("SELECT id FROM users WHERE pseudo = ?", [pseudo], (err, row) => {
        if (err) return res.status(500).json({ success: false, message: "Erreur serveur" });
        if (row) return res.status(409).json({ success: false, message: "Ce pseudo est déjà pris." });

        const aegisID = "AE-" + Math.floor(1000 + Math.random() * 9000) + "-" + Math.floor(1000 + Math.random() * 9000);

        db.run(
            "INSERT INTO users (aegisID, publicKey, signingPublicKey, pseudo) VALUES (?, ?, ?, ?)",
            [aegisID, publicKey, signingPublicKey, pseudo],
            function(err) {
                if (err) return res.status(500).json({ success: false, message: "Erreur SQL lors de l'inscription." });
                res.json({ success: true, aegisID });
            }
        );
    });
});

// Récupérer une clé publique (chiffrement)
app.get('/get-key/:aegisID', (req, res) => {
    const { aegisID } = req.params;
    db.get("SELECT publicKey FROM users WHERE aegisID = ?", [aegisID], (err, row) => {
        if (err) return res.status(500).send(err.message);
        if (!row) return res.status(404).json({ error: "Utilisateur non trouvé" });
        res.json({ publicKey: row.publicKey });
    });
});

// Envoyer un message
app.post('/send-message', (req, res) => {
    // Le client envoie ces 4 champs cryptographiques en plus des IDs
    const { recipientID, senderID, encryptedKey, encryptedMessage, iv, signature } = req.body;
    
    // Vérification stricte des données entrantes
    if (!recipientID || !encryptedMessage || !encryptedKey || !iv || !signature) {
        console.error("Erreur /send-message: Données manquantes dans le body", req.body);
        return res.status(400).json({ error: "Données manquantes ou format invalide" });
    }

    const stmt = db.prepare(`
        INSERT INTO messages 
        (recipientID, senderID, encryptedKey, encryptedMessage, iv, signature) 
        VALUES (?, ?, ?, ?, ?, ?)
    `);
    
    stmt.run([recipientID, senderID || 'Anonyme', encryptedKey, encryptedMessage, iv, signature], function(err) {
        if (err) {
            console.error("Erreur SQL lors de l'insertion du message:", err);
            return res.status(500).json({ error: "Erreur serveur lors de l'envoi" });
        }
        res.json({ success: true, messageId: this.lastID });
    });
    stmt.finalize();
});

// Récupérer les messages (et la clé de signature pour vérifier l'identité)
app.get('/get-messages/:aegisID', (req, res) => {
    const { aegisID } = req.params;

    const query = `
        SELECT 
            m.*, 
            u.pseudo AS senderPseudo,
            u.signingPublicKey
        FROM messages m
        LEFT JOIN users u ON m.senderID = u.aegisID
        WHERE m.recipientID = ?
    `;

    db.all(query, [aegisID], (err, rows) => {
        if (err) {
            console.error("Erreur SQL lors de la récupération des messages:", err);
            return res.status(500).json({ error: "Erreur serveur" });
        }

        if (rows && rows.length > 0) {
            // Effacement immédiat (Zero-Knowledge)
            db.run("DELETE FROM messages WHERE recipientID = ?", [aegisID]);
        }

        res.json({ messages: rows || [] });
    });
});

app.listen(PORT, () => console.log(`Serveur AEGIS prêt sur le port ${PORT}`));