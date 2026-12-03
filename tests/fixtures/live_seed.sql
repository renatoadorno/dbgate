SET NAMES utf8mb4;

CREATE TABLE app.samples (
    id INT PRIMARY KEY,
    label VARCHAR(50) NOT NULL,
    amount DECIMAL(10, 2) NOT NULL,
    created DATE NOT NULL,
    payload JSON NOT NULL,
    raw BLOB NOT NULL,
    maybe INT NULL,
    flag TINYINT(1) NOT NULL
);

INSERT INTO app.samples VALUES
    (1, 'ação', 12.50, '2026-01-02', '{"a": 1}', 0x00FF10, NULL, 1),
    (2, 'barra \\ invertida', 0.00, '2026-12-03', '[]', X'', 7, 0);

CREATE USER 'ro'@'%' IDENTIFIED BY 'ro-live-pass';
GRANT SELECT ON app.* TO 'ro'@'%';
