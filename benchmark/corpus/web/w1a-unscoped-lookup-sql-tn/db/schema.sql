CREATE TABLE statuses (id int primary key, label text);
CREATE TABLE orders (id int primary key, user_id int, total int);
