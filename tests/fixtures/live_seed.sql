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

-- `fiscal` cobre o tipo YEAR. A exclusão em massa deixa espaço livre (`DATA_FREE`) para o
-- diagnóstico de fragmentação, numa tabela permitida e numa negada; o `ANALYZE` renova o
-- cache de estatísticas do 8.0. Ele roda antes do purge, e a amostra padrão de 20 páginas cai
-- quase toda em linhas apagadas e estima perto de 0: o preflight dos testes deixaria passar.
-- `STATS_SAMPLE_PAGES` acima das ~300 páginas da tabela faz o `ANALYZE` contar a tabela inteira.
CREATE TABLE app.audit_log (
    id INT PRIMARY KEY,
    fiscal YEAR NOT NULL DEFAULT 2026,
    pad CHAR(255) NOT NULL DEFAULT ''
) STATS_SAMPLE_PAGES = 1000;
CREATE TABLE app.audit_secrets LIKE app.audit_log;
INSERT INTO app.audit_log (id)
SELECT a.n + 10 * b.n + 100 * c.n + 1000 * d.n
FROM (SELECT 0 AS n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4
      UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9) a,
     (SELECT 0 AS n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4
      UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9) b,
     (SELECT 0 AS n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4
      UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9) c,
     (SELECT 0 AS n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4
      UNION ALL SELECT 5) d;
INSERT INTO app.audit_secrets SELECT * FROM app.audit_log;
DELETE FROM app.audit_log WHERE id >= 100;
DELETE FROM app.audit_secrets WHERE id >= 100;
ANALYZE TABLE app.audit_log, app.audit_secrets;

CREATE USER 'ro'@'%' IDENTIFIED BY 'ro-live-pass';
GRANT SELECT ON app.* TO 'ro'@'%';

CREATE USER 'ops'@'%' IDENTIFIED BY 'ops-live-pass';
GRANT SELECT ON app.* TO 'ops'@'%';
-- Com `SHOW VIEW` o dbgate enxerga as tabelas de origem das views; o `ro` fica sem.
GRANT SHOW VIEW ON app.* TO 'ops'@'%';
GRANT PROCESS ON *.* TO 'ops'@'%';
GRANT SELECT ON performance_schema.* TO 'ops'@'%';
GRANT SELECT, EXECUTE ON sys.* TO 'ops'@'%';

-- Só os testes usam o `rw`, para provocar espera por trava com duas transações.
CREATE USER 'rw'@'%' IDENTIFIED BY 'rw-live-pass';
GRANT SELECT, UPDATE ON app.* TO 'rw'@'%';

-- Escrita (`mutate`): banco à parte, para os testes de escrita não mudarem o que os de leitura
-- leem. Cada teste usa o seu `bucket` ou a sua tabela, porque rodam em paralelo.
CREATE DATABASE app_write;

CREATE TABLE app_write.items (
    id INT PRIMARY KEY,
    bucket VARCHAR(20) NOT NULL,
    qty INT NOT NULL DEFAULT 0,
    note VARCHAR(100) NULL,
    KEY idx_items_bucket (bucket)
);
INSERT INTO app_write.items (id, bucket)
WITH RECURSIVE seq (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 120)
SELECT n, 'many' FROM seq;
INSERT INTO app_write.items (id, bucket) VALUES
    (201, 'apply'), (202, 'apply'), (203, 'apply'),
    (301, 'dry'), (302, 'dry'), (303, 'dry'), (304, 'dry'), (305, 'dry'),
    (501, 'locked'), (601, 'scan'), (701, 'func');

CREATE TABLE app_write.item_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    item_id INT NOT NULL
);
CREATE TRIGGER app_write.items_audit AFTER UPDATE ON app_write.items
    FOR EACH ROW INSERT INTO app_write.item_log (item_id) VALUES (NEW.id);

CREATE TABLE app_write.parents (id INT PRIMARY KEY, label VARCHAR(20) NOT NULL);
CREATE TABLE app_write.children (
    id INT PRIMARY KEY,
    parent_id INT NOT NULL,
    CONSTRAINT fk_children_parent FOREIGN KEY (parent_id) REFERENCES app_write.parents (id)
        ON DELETE CASCADE ON UPDATE CASCADE
);
INSERT INTO app_write.parents VALUES (1, 'a'), (2, 'b');
INSERT INTO app_write.children VALUES (1, 1), (2, 1);

CREATE TABLE app_write.legacy (id INT PRIMARY KEY, label VARCHAR(20) NOT NULL) ENGINE = MyISAM;
INSERT INTO app_write.legacy VALUES (1, 'x');
CREATE VIEW app_write.items_view AS SELECT id, note FROM app_write.items;

CREATE TABLE app_write.inserts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    label VARCHAR(20) NOT NULL
);

-- Função armazenada que grava fora da tabela alvo, chamada direto ou por uma view: o que ela
-- grava não entra na contagem do MySQL, e a escrita que a alcança precisa ser recusada.
CREATE TABLE app_write.side_effects (id INT AUTO_INCREMENT PRIMARY KEY);
DELIMITER //
CREATE FUNCTION app_write.record_side_effect() RETURNS INT DETERMINISTIC MODIFIES SQL DATA
BEGIN
    INSERT INTO app_write.side_effects () VALUES ();
    RETURN 0;
END //
DELIMITER ;
CREATE VIEW app_write.items_effect AS
    SELECT id FROM app_write.items WHERE app_write.record_side_effect() = 0;

GRANT SELECT, INSERT, UPDATE, DELETE ON app_write.* TO 'rw'@'%';
GRANT EXECUTE ON FUNCTION app_write.record_side_effect TO 'rw'@'%';
-- Sem `TRIGGER` na tabela, o `information_schema.TRIGGERS` não mostra o trigger dela.
GRANT TRIGGER ON app_write.items TO 'rw'@'%';
