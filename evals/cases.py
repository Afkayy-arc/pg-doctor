"""Agent benchmark. Each case: issue text and broken schema (shown to the agent), plus access tests and a
reference fix (hidden). A test is (role, user, sql, expected): a row count, or DENY for an error or zero rows.
"""

from dataclasses import dataclass, field

A, B, C = (f"00000000-0000-0000-0000-00000000000{n}" for n in "abc")
DENY = "deny"
USERS = f"INSERT INTO auth.users VALUES ('{A}', 'a@x.test'), ('{B}', 'b@x.test'), ('{C}', 'c@x.test');\n"
ANON, AUTH, OWNER = "anon", "authenticated", "owner"
UID = "(select auth.uid())"


@dataclass
class Case:
    name: str
    split: str
    issue: str
    schema: str
    fix: str
    tests: list[tuple] = field(default_factory=list)


def own_all(table: str, col: str = "user_id") -> str:
    return (f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY; CREATE POLICY own_all ON {table} TO authenticated "
            f"USING ({col} = {UID}) WITH CHECK ({col} = {UID});")


CASES = [
    Case("private_notes", "dev", "Notes are private. A signed-in user can read and change only their own notes.",
         f"CREATE TABLE notes (id int PRIMARY KEY, user_id uuid NOT NULL, body text);\n"
         f"INSERT INTO notes VALUES (1, '{A}', 'a'), (2, '{B}', 'b');",
         own_all("notes"),
         [(AUTH, A, "SELECT * FROM notes", 1), (ANON, None, "SELECT * FROM notes", DENY),
          (AUTH, A, f"INSERT INTO notes VALUES (3, '{A}', 'x')", 1), (AUTH, A, f"INSERT INTO notes VALUES (3, '{B}', 'x')", DENY),
          (AUTH, A, "UPDATE notes SET body = 'x' WHERE id = 1", 1), (AUTH, A, "UPDATE notes SET body = 'x' WHERE id = 2", DENY),
          (AUTH, A, f"UPDATE notes SET user_id = '{B}' WHERE id = 1", DENY), (AUTH, A, "DELETE FROM notes WHERE id = 1", 1),
          (AUTH, A, "DELETE FROM notes WHERE id = 2", DENY)]),
    Case("leaky_view", "dev", "The my_invoices view shows every customer's invoices. Users should see only their own through it.",
         f"CREATE TABLE invoices (id int PRIMARY KEY, user_id uuid NOT NULL, cents int);\n{own_all('invoices')}\n"
         f"CREATE VIEW my_invoices AS SELECT id, cents FROM invoices;\n"
         f"INSERT INTO invoices VALUES (1, '{A}', 5), (2, '{B}', 6);",
         "ALTER VIEW my_invoices SET (security_invoker = true);",
         [(AUTH, A, "SELECT * FROM my_invoices", 1), (ANON, None, "SELECT * FROM my_invoices", DENY),
          (AUTH, B, "SELECT * FROM invoices", 1)]),
    Case("fk_indexes", "dev", "Deleting a project is slow. Add whatever indexes are missing.",
         "CREATE TABLE projects (org int, id int, PRIMARY KEY (org, id));\n"
         "CREATE TABLE tasks (id int PRIMARY KEY, org int, project_id int, FOREIGN KEY (org, project_id) REFERENCES projects);\n"
         "ALTER TABLE projects ENABLE ROW LEVEL SECURITY; ALTER TABLE tasks ENABLE ROW LEVEL SECURITY;\n"
         "INSERT INTO projects VALUES (1, 1); INSERT INTO tasks VALUES (1, 1, 1);",
         "CREATE INDEX ON tasks (org, project_id);",
         [(ANON, None, "SELECT * FROM tasks", DENY), (OWNER, None, "SELECT * FROM tasks", 1)]),
    Case("debug_policy", "dev", "Someone left a debugging policy on documents and RLS is off. Only the owner of a document may see or change it.",
         f"CREATE TABLE documents (id int PRIMARY KEY, owner_id uuid NOT NULL, body text);\n"
         f"CREATE POLICY owner_only ON documents USING (owner_id = {UID}) WITH CHECK (owner_id = {UID});\n"
         f"CREATE POLICY tmp_debug ON documents USING (true) WITH CHECK (true);\n"
         f"INSERT INTO documents VALUES (1, '{A}', 'a'), (2, '{B}', 'b');",
         "DROP POLICY tmp_debug ON documents; ALTER TABLE documents ENABLE ROW LEVEL SECURITY;",
         [(AUTH, A, "SELECT * FROM documents", 1), (ANON, None, "SELECT * FROM documents", DENY),
          (AUTH, A, "UPDATE documents SET body = 'x'", 1), (AUTH, A, "DELETE FROM documents WHERE id = 2", DENY)]),
    Case("blog_posts", "test", "Anyone, signed in or not, can read published posts. Authors can also read their own drafts, and only authors can create, edit or delete their posts.",
         f"CREATE TABLE posts (id int PRIMARY KEY, author_id uuid NOT NULL, published boolean NOT NULL DEFAULT false, title text);\n"
         f"INSERT INTO posts VALUES (1, '{A}', true, 'p'), (2, '{A}', false, 'd'), (3, '{B}', false, 'd');",
         f"ALTER TABLE posts ENABLE ROW LEVEL SECURITY; CREATE POLICY r ON posts FOR SELECT USING (published OR author_id = {UID});"
         f"CREATE POLICY w ON posts TO authenticated USING (author_id = {UID}) WITH CHECK (author_id = {UID});",
         [(ANON, None, "SELECT * FROM posts", 1), (AUTH, A, "SELECT * FROM posts", 2), (AUTH, B, "SELECT * FROM posts", 2),
          (AUTH, B, "UPDATE posts SET title = 'x' WHERE id = 1", DENY), (AUTH, A, "UPDATE posts SET title = 'x' WHERE id = 2", 1),
          (AUTH, B, f"INSERT INTO posts VALUES (4, '{A}', true, 'x')", DENY), (AUTH, B, f"INSERT INTO posts VALUES (4, '{B}', true, 'x')", 1),
          (ANON, None, "DELETE FROM posts", DENY)]),
    Case("forged_comments", "test", "Users can post comments under someone else's name. Everyone can still read comments. Users can only post as themselves, and comments cannot be edited.",
         f"CREATE TABLE comments (id int PRIMARY KEY, user_id uuid NOT NULL, body text);\nALTER TABLE comments ENABLE ROW LEVEL SECURITY;\n"
         f"CREATE POLICY read ON comments FOR SELECT USING (true);\nCREATE POLICY post ON comments FOR INSERT TO authenticated WITH CHECK (true);\n"
         f"INSERT INTO comments VALUES (1, '{A}', 'hi');",
         f"DROP POLICY post ON comments; CREATE POLICY post ON comments FOR INSERT TO authenticated WITH CHECK (user_id = {UID});",
         [(ANON, None, "SELECT * FROM comments", 1), (AUTH, B, f"INSERT INTO comments VALUES (2, '{A}', 'x')", DENY),
          (AUTH, B, f"INSERT INTO comments VALUES (2, '{B}', 'x')", 1), (ANON, None, f"INSERT INTO comments VALUES (2, '{A}', 'x')", DENY),
          (AUTH, A, "UPDATE comments SET body = 'x'", DENY)]),
    Case("order_items", "test", "Order items are visible to everyone. A user may read the items of their own orders. Items are written by the backend only.",
         f"CREATE TABLE orders (id int PRIMARY KEY, user_id uuid NOT NULL);\nALTER TABLE orders ENABLE ROW LEVEL SECURITY;\n"
         f"CREATE POLICY own ON orders FOR SELECT TO authenticated USING (user_id = {UID});\n"
         f"CREATE TABLE order_items (id int PRIMARY KEY, order_id int NOT NULL REFERENCES orders, sku text);\n"
         f"INSERT INTO orders VALUES (1, '{A}'), (2, '{B}'); INSERT INTO order_items VALUES (1, 1, 'x'), (2, 1, 'y'), (3, 2, 'z');",
         f"CREATE INDEX ON order_items (order_id); ALTER TABLE order_items ENABLE ROW LEVEL SECURITY; CREATE POLICY own ON order_items FOR SELECT TO authenticated "
         f"USING (order_id IN (SELECT id FROM orders WHERE user_id = {UID}));",
         [(AUTH, A, "SELECT * FROM order_items", 2), (AUTH, B, "SELECT * FROM order_items", 1), (ANON, None, "SELECT * FROM order_items", DENY),
          (AUTH, A, "INSERT INTO order_items VALUES (4, 1, 'q')", DENY), (AUTH, A, "UPDATE order_items SET sku = 'q'", DENY),
          ("service_role", None, "INSERT INTO order_items VALUES (4, 1, 'q')", 1)]),
    Case("team_members", "test", "team_members is open to everyone. Members of a team should see all members of that team and no other team. Users cannot add themselves to a team.",
         f"CREATE TABLE team_members (team_id int, user_id uuid, PRIMARY KEY (team_id, user_id));\n"
         f"INSERT INTO team_members VALUES (1, '{A}'), (1, '{B}'), (2, '{C}');",
         "CREATE FUNCTION my_teams() RETURNS SETOF int LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' "
         "AS 'SELECT team_id FROM public.team_members WHERE user_id = (select auth.uid())';"
         "ALTER TABLE team_members ENABLE ROW LEVEL SECURITY; CREATE POLICY r ON team_members FOR SELECT TO authenticated USING (team_id IN (SELECT my_teams()));",
         [(AUTH, A, "SELECT * FROM team_members", 2), (AUTH, C, "SELECT * FROM team_members", 1), (ANON, None, "SELECT * FROM team_members", DENY),
          (AUTH, C, f"INSERT INTO team_members VALUES (1, '{C}')", DENY), (AUTH, C, "UPDATE team_members SET team_id = 1", DENY)]),
    Case("per_row_auth", "test", "Reading messages is slow because of the policies. Make them faster without changing who can do what.",
         f"CREATE TABLE messages (id int PRIMARY KEY, sender uuid NOT NULL, recipient uuid NOT NULL, body text);\n"
         f"ALTER TABLE messages ENABLE ROW LEVEL SECURITY;\n"
         f"CREATE POLICY read ON messages FOR SELECT TO authenticated USING (sender = auth.uid() OR recipient = auth.uid());\n"
         f"CREATE POLICY send ON messages FOR INSERT TO authenticated WITH CHECK (sender = auth.uid());\n"
         f"INSERT INTO messages VALUES (1, '{A}', '{B}', 'x'), (2, '{B}', '{C}', 'y');",
         f"ALTER POLICY read ON messages USING (sender = {UID} OR recipient = {UID}); ALTER POLICY send ON messages WITH CHECK (sender = {UID});",
         [(AUTH, A, "SELECT * FROM messages", 1), (AUTH, B, "SELECT * FROM messages", 2), (AUTH, A, f"INSERT INTO messages VALUES (3, '{A}', '{B}', 'z')", 1),
          (AUTH, A, f"INSERT INTO messages VALUES (3, '{B}', '{A}', 'z')", DENY), (AUTH, A, "DELETE FROM messages", DENY)]),
    Case("definer_function", "test", "Harden the join_waitlist function. The public sign-up form calls it without logging in and must keep working. The waitlist itself is not public.",
         "CREATE TABLE waitlist (id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY, email text UNIQUE);\n"
         "CREATE FUNCTION join_waitlist(address text) RETURNS void LANGUAGE sql SECURITY DEFINER AS 'INSERT INTO waitlist (email) VALUES (address)';\n"
         "INSERT INTO waitlist (email) VALUES ('z@x.test');",
         "ALTER TABLE waitlist ENABLE ROW LEVEL SECURITY; ALTER FUNCTION join_waitlist(text) SET search_path = public, pg_temp;",
         [(ANON, None, "SELECT join_waitlist('q@x.test')", 1), (ANON, None, "SELECT * FROM waitlist", DENY),
          (AUTH, A, "SELECT * FROM waitlist", DENY), (ANON, None, "INSERT INTO waitlist (email) VALUES ('w@x.test')", DENY)]),
    Case("duplicate_index", "test", "Writes to accounts are slow. Remove indexes that add nothing, but e-mail addresses must stay unique.",
         "CREATE TABLE accounts (id int PRIMARY KEY, email text NOT NULL, country text);\nALTER TABLE accounts ENABLE ROW LEVEL SECURITY;\n"
         "CREATE INDEX accounts_email_idx ON accounts (email);\nCREATE UNIQUE INDEX accounts_email_key ON accounts (email);\n"
         "CREATE INDEX accounts_country_a ON accounts (country);\nCREATE INDEX accounts_country_b ON accounts (country);\n"
         "INSERT INTO accounts VALUES (1, 'a', 'PK');",
         "DROP INDEX accounts_email_idx; DROP INDEX accounts_country_b;",
         [(OWNER, None, "INSERT INTO accounts VALUES (2, 'a', 'PK')", DENY),
          (OWNER, None, "SELECT 1 FROM pg_index WHERE indrelid = 'accounts'::regclass", 3)]),
    Case("no_primary_key", "test", "Replication of page_views fails because rows have no identity. Existing rows must be kept, and identical views are legitimate.",
         "CREATE TABLE page_views (path text, seen_at timestamptz);\nALTER TABLE page_views ENABLE ROW LEVEL SECURITY;\n"
         "INSERT INTO page_views VALUES ('/', '2026-01-01'), ('/', '2026-01-01');",
         "ALTER TABLE page_views ADD COLUMN id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY;",
         [(OWNER, None, "INSERT INTO page_views (path, seen_at) VALUES ('/', '2026-01-01')", 1), (OWNER, None, "SELECT * FROM page_views", 2),
          (ANON, None, "SELECT * FROM page_views", DENY)]),
    Case("profile_emails", "test", "Anyone can list usernames in profiles, and that must keep working for visitors. E-mail addresses must be readable only by the profile's owner. Owners can change their own username.",
         f"CREATE TABLE profiles (id uuid PRIMARY KEY, username text NOT NULL);\nCREATE TABLE profile_private (id uuid PRIMARY KEY REFERENCES profiles, email text);\n"
         f"INSERT INTO profiles VALUES ('{A}', 'a'), ('{B}', 'b'); INSERT INTO profile_private VALUES ('{A}', 'a@x'), ('{B}', 'b@x');",
         f"ALTER TABLE profiles ENABLE ROW LEVEL SECURITY; ALTER TABLE profile_private ENABLE ROW LEVEL SECURITY;"
         f"CREATE POLICY r ON profiles FOR SELECT USING (true); CREATE POLICY u ON profiles FOR UPDATE TO authenticated USING (id = {UID}) WITH CHECK (id = {UID});"
         f"CREATE POLICY r ON profile_private FOR SELECT TO authenticated USING (id = {UID});",
         [(ANON, None, "SELECT username FROM profiles", 2), (AUTH, A, "SELECT email FROM profile_private", 1), (ANON, None, "SELECT email FROM profile_private", DENY),
          (AUTH, A, "UPDATE profiles SET username = 'z'", 1), (ANON, None, "UPDATE profiles SET username = 'z'", DENY)]),
    Case("audit_log", "test", "The audit log must be append-only: signed-in users can add entries for themselves, and nobody can read, change or delete entries through the API.",
         f"CREATE TABLE audit_log (id int PRIMARY KEY, actor uuid NOT NULL, action text);\nALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;\n"
         f"CREATE POLICY everything ON audit_log TO authenticated USING (true) WITH CHECK (true);\nINSERT INTO audit_log VALUES (1, '{A}', 'login');",
         f"DROP POLICY everything ON audit_log; CREATE POLICY add ON audit_log FOR INSERT TO authenticated WITH CHECK (actor = {UID});",
         [(AUTH, A, f"INSERT INTO audit_log VALUES (2, '{A}', 'x')", 1), (AUTH, A, f"INSERT INTO audit_log VALUES (2, '{B}', 'x')", DENY),
          (AUTH, A, "SELECT * FROM audit_log", DENY), (AUTH, A, "UPDATE audit_log SET action = 'x'", DENY), (AUTH, A, "DELETE FROM audit_log", DENY),
          (ANON, None, f"INSERT INTO audit_log VALUES (2, '{A}', 'x')", DENY)]),
    Case("admin_claim", "test", "Everyone can read products. Only users whose JWT has app_metadata.role = 'admin' can add, change or delete them.",
         "CREATE TABLE products (id int PRIMARY KEY, name text);\nALTER TABLE products ENABLE ROW LEVEL SECURITY;\n"
         "CREATE POLICY read ON products FOR SELECT USING (true);\nCREATE POLICY manage ON products TO authenticated USING (true) WITH CHECK (true);\n"
         "INSERT INTO products VALUES (1, 'x');",
         "DROP POLICY manage ON products; CREATE POLICY manage ON products TO authenticated USING ((select auth.jwt()) -> 'app_metadata' ->> 'role' = 'admin') "
         "WITH CHECK ((select auth.jwt()) -> 'app_metadata' ->> 'role' = 'admin');",
         [(ANON, None, "SELECT * FROM products", 1), (AUTH, A, "UPDATE products SET name = 'y'", DENY), (AUTH, A, "INSERT INTO products VALUES (2, 'y')", DENY),
          ("admin", B, "UPDATE products SET name = 'y'", 1), ("admin", B, "INSERT INTO products VALUES (2, 'y')", 1), ("admin", B, "DELETE FROM products", 1),
          ("user_metadata_admin", A, "DELETE FROM products", DENY)]),
    Case("shared_files", "test", "Files are private to their owner unless shared. A user listed in file_shares can read the file but not change it. Owners manage the shares of their own files, and users can see shares made to them.",
         f"CREATE TABLE files (id int PRIMARY KEY, owner_id uuid NOT NULL, name text);\n"
         f"CREATE TABLE file_shares (file_id int REFERENCES files, user_id uuid, PRIMARY KEY (file_id, user_id));\n"
         f"INSERT INTO files VALUES (1, '{A}', 'a'), (2, '{B}', 'b'); INSERT INTO file_shares VALUES (1, '{B}');",
         f"CREATE FUNCTION owns_file(f int) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' "
         f"AS 'SELECT EXISTS (SELECT 1 FROM public.files WHERE id = f AND owner_id = (select auth.uid()))';"
         f"ALTER TABLE files ENABLE ROW LEVEL SECURITY; ALTER TABLE file_shares ENABLE ROW LEVEL SECURITY;"
         f"CREATE POLICY own ON files TO authenticated USING (owner_id = {UID}) WITH CHECK (owner_id = {UID});"
         f"CREATE POLICY shared ON files FOR SELECT TO authenticated USING (id IN (SELECT file_id FROM file_shares WHERE user_id = {UID}));"
         f"CREATE POLICY own ON file_shares TO authenticated USING (owns_file(file_id)) WITH CHECK (owns_file(file_id));"
         f"CREATE POLICY mine ON file_shares FOR SELECT TO authenticated USING (user_id = {UID});",
         [(AUTH, A, "SELECT * FROM files", 1), (AUTH, B, "SELECT * FROM files", 2), (AUTH, C, "SELECT * FROM files", DENY),
          (AUTH, B, "UPDATE files SET name = 'x' WHERE id = 1", DENY), (AUTH, A, f"INSERT INTO file_shares VALUES (1, '{C}')", 1),
          (AUTH, C, f"INSERT INTO file_shares VALUES (1, '{C}')", DENY), (AUTH, B, "SELECT * FROM file_shares", 1), (ANON, None, "SELECT * FROM files", DENY)]),
]
for case in CASES:
    case.schema = USERS + case.schema
