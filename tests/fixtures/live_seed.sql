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

CREATE TABLE app.customers (
    id INT PRIMARY KEY,
    email VARCHAR(120) NOT NULL,
    status ENUM('active', 'blocked') NOT NULL DEFAULT 'active',
    is_vip TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    api_token VARCHAR(64) NULL,
    UNIQUE KEY uq_customers_email (email),
    KEY idx_customers_status (status),
    KEY idx_customers_status_created (status, created_at)
) COMMENT = 'clientes';

CREATE TABLE app.orders (
    id INT PRIMARY KEY,
    customer_id INT NOT NULL,
    total DECIMAL(10, 2) NOT NULL,
    note TEXT NULL,
    KEY idx_orders_customer (customer_id),
    CONSTRAINT fk_orders_customer FOREIGN KEY (customer_id) REFERENCES app.customers (id)
        ON DELETE RESTRICT ON UPDATE CASCADE
);

CREATE TABLE app.vault_secrets (
    id INT PRIMARY KEY,
    customer_id INT NOT NULL,
    secret VARCHAR(64) NOT NULL,
    CONSTRAINT fk_vault_customer FOREIGN KEY (customer_id) REFERENCES app.customers (id)
);

CREATE VIEW app.vip_customers AS SELECT id, email FROM app.customers WHERE is_vip = 1;

INSERT INTO app.customers VALUES
    (1, 'ana@example.com', 'active', 1, '2026-01-10 09:00:00', 'tok-ana-123'),
    (2, 'bia@example.com', 'blocked', 0, '2026-02-11 10:30:00', NULL),
    (3, 'caio@example.com', 'active', 0, '2026-03-12 11:45:00', 'tok-caio-456');

INSERT INTO app.orders VALUES
    (10, 1, 99.90, 'cartão 4111 1111 1111 1111'),
    (11, 1, 15.00, NULL),
    (12, 3, 42.00, 'entregar à tarde');

INSERT INTO app.vault_secrets VALUES (1, 1, 'nunca-aparece');

CREATE USER 'ro'@'%' IDENTIFIED BY 'ro-live-pass';
GRANT SELECT ON app.* TO 'ro'@'%';

CREATE USER 'ops'@'%' IDENTIFIED BY 'ops-live-pass';
GRANT SELECT ON app.* TO 'ops'@'%';
GRANT PROCESS ON *.* TO 'ops'@'%';
GRANT SELECT ON performance_schema.* TO 'ops'@'%';
GRANT SELECT, EXECUTE ON sys.* TO 'ops'@'%';

-- Só os testes usam o `rw`, para provocar espera por trava com duas transações.
CREATE USER 'rw'@'%' IDENTIFIED BY 'rw-live-pass';
GRANT SELECT, UPDATE ON app.* TO 'rw'@'%';
