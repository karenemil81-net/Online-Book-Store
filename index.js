import express from "express";
import bodyParser from "body-parser";
import pg from "pg";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy } from "passport-local";
import GoogleStrategy from "passport-google-oauth2";
import session from "express-session";
import env from "dotenv";
import multer from "multer";
import path from "path";


const app = express();
const port = 3000;
const saltRounds = 10;
env.config();

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true,
    cookie: {
      maxAge: 7 * 24 * 60 * 60 * 1000,
    },
  })
);

app.set("view engine", "ejs");
app.use(passport.initialize());
app.use(passport.session());

app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static("public"));

const db = new pg.Client({
  user: process.env.PG_USER,
  host: process.env.PG_HOST,
  database: process.env.PG_DATABASE,
  password: process.env.PG_PASSWORD,
  port: process.env.PG_PORT,
});
db.connect();

const adminPath = process.env.ADMIN_PANEL_PATH


const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, "public/assets/img");
  },
  filename: function (req, file, cb) {
    const uniqueSuffix = Date.now() + "-" + Math.round(Math.random() * 1e9);
    cb(null, uniqueSuffix + path.extname(file.originalname));
  },
});

const upload = multer({ storage: storage });

let isSign = false;


app.use(async (req, res, next) => {
  if (req.isAuthenticated()) {
    try {
      const result = await db.query(
        `SELECT SUM(quantity) AS count
         FROM order_items oi
         JOIN orders o ON oi.order_id = o.id
         WHERE o.customer_id = $1`,
        [req.user.customer_id]
      );
      res.locals.cartCount = result.rows[0].count || 0;
    } catch (err) {
      console.error("Error fetching cart count:", err);
      res.locals.cartCount = 0;
    }
  } else {
    res.locals.cartCount = 0;
  }
  next();
});

// ----------------- Routes -----------------

app.get("/", async (req, res) => {
  const result = await db.query("SELECT COUNT(*) FROM customers;");
  const num_of_customers= (result.rows[0].count);

  const result1 = await db.query("SELECT COUNT(*) FROM books;");
  const num_of_books= (result1.rows[0].count);

  const result2 = await db.query("SELECT COUNT(DISTINCT author)  FROM books;");
  const num_of_authors= (result2.rows[0].count);

  const result3 = await db.query("SELECT COUNT(DISTINCT category)  FROM books;");
  const num_of_categories= (result3.rows[0].count);

  const newReleasesResult = await db.query(
      "SELECT * FROM books ORDER BY id DESC LIMIT 5"
    );
  const newReleases = newReleasesResult.rows;
  res.render("index.ejs", {
  isSign: req.isAuthenticated(),
  user: req.user ,
  customer_number : num_of_customers ,
  books_number : num_of_books ,
  author_number :num_of_authors ,
  categories_number :num_of_categories,
  newReleases: newReleases,
  });
});

app.get("/signup", (req, res) => {
  res.render("signup", { errorMessage: "" });
});

app.post("/signup", async (req, res) => {
  const email = req.body.email;
  const firstName = req.body.fname;
  const lastName = req.body.lname;
  const phone = req.body.phone;
  const password = req.body.psw;

  try {
    const checkResult = await db.query("SELECT * FROM customers WHERE email = $1", [
      email,
    ]);

    if (checkResult.rows.length > 0) {
      return res.redirect("/login");
    } else {
      bcrypt.hash(password, saltRounds, async (err, hash) => {
        if (err) {
          console.error("Error hashing password:", err);
        } else {
          const result = await db.query(
            "INSERT INTO customers (email, first_name, last_name, phone_number, password) VALUES ($1,$2,$3,$4,$5) RETURNING *",
            [email, firstName, lastName, phone, hash]
          );

          const user = result.rows[0];
          req.login(user, (err) => {
            if (err) {
              console.log(err);
              return res.redirect("/login");
            }
            res.redirect("/");
          });
        }
      });
    }
  } catch (err) {
    console.log(err);
  }
});

app.get("/login", (req, res) => {
  res.render("login.ejs", { errorMessage: "" });
});

app.post("/login", (req, res, next) => {
  passport.authenticate("local", (err, user, info) => {
    if (err) return next(err);
    if (!user) {
      return res.render("login.ejs", { errorMessage: "Invalid email or password" });
    }
    req.login(user, (err) => {
      if (err) return next(err);
      return res.redirect("/");
    });
  })(req, res, next);
});


app.get("/logout", (req, res, next) => {
  req.logout(function(err) {
    if (err) return next(err);
    res.redirect("/");
  });
});

app.get("/new-arrivals", async (req, res) => {
  try {
    const result = await db.query(
      "SELECT * FROM books ORDER BY id DESC LIMIT 20"
    );

    let books = result.rows;

    if (req.user) {
      const wishlistResult = await db.query(
        "SELECT book_id FROM wishlist WHERE customer_id = $1",
        [req.user.customer_id]
      );
      const wishlistIds = wishlistResult.rows.map(row => row.book_id);

      books = books.map(book => ({
        ...book,
        inWishlist: wishlistIds.includes(book.id)
      }));
    }

    res.render("index.ejs", {
      books: books,
      user: req.user,
      isSign: req.isAuthenticated()
    });
  } catch (err) {
    console.error("Error fetching new arrivals:", err);
    res.status(500).send("Error fetching new arrivals");
  }
});

app.get(
  "/auth/google",
  passport.authenticate("google", {
    scope: ["profile", "email"],
  })
);

app.get("/auth/google/secrets", (req, res, next) => {
  passport.authenticate("google", (err, user) => {
    if (err) return next(err);
    if (!user) return res.redirect("/login");

    req.login(user, (err) => {
      if (err) return next(err);

      if (user.isNewUser) {
        return res.redirect("/complete-profile");
      } else {
        return res.redirect("/");
      }
    });
  })(req, res, next);
});


// Google users complete profile
app.get("/complete-profile", (req, res) => {
  if (!req.isAuthenticated()) {
    return res.redirect("/login");
  }

  res.render("complete-profile.ejs", {
    user: req.user
  });
});


app.post("/complete-profile", async (req, res) => {
  if (!req.user) {
    return res.redirect("/login");
  }

  const { first_name, last_name, phone } = req.body;

  try {
    await db.query(
      `
      UPDATE customers
      SET first_name = $1,
          last_name = $2,
          phone_number = $3
      WHERE customer_id = $4
      `,
      [
        first_name,
        last_name,
        phone,
        req.user.customer_id
      ]
    );


    const result = await db.query(
      "SELECT * FROM customers WHERE customer_id = $1",
      [req.user.customer_id]
    );


    req.login(result.rows[0], (err) => {
      if (err) {
        console.log(err);
      }

      res.redirect("/");
    });


  } catch (err) {
    console.log(err);
    res.status(500).send("Error updating profile");
  }
});

app.get("/profile", (req, res) => {
  if (!req.isAuthenticated()) {
    return res.redirect("/login");
  }

  res.render("profile.ejs", {
    user: req.user,
    successMessage: req.query.success
  });
});

app.post("/profile/update", async (req, res) => {
  if (!req.user) return res.redirect("/login");

  const { first_name, last_name, email, phone, password } = req.body;

  try {
    let query;
    let values;

    if (password && password.trim() !== "") {
      // Update with new password
      const hashedPassword = await bcrypt.hash(password, saltRounds);
      query = `
        UPDATE customers
        SET first_name = $1,
            last_name = $2,
            email = $3,
            phone_number = $4,
            password = $5
        WHERE customer_id = $6
      `;
      values = [first_name, last_name, email, phone, hashedPassword, req.user.customer_id];
    } else {
      query = `
        UPDATE customers
        SET first_name = $1,
            last_name = $2,
            email = $3,
            phone_number = $4
        WHERE customer_id = $5
      `;
      values = [first_name, last_name, email, phone, req.user.customer_id];
    }

    await db.query(query, values);

    const result = await db.query(
      "SELECT * FROM customers WHERE customer_id = $1",
      [req.user.customer_id]
    );

    req.login(result.rows[0], (err) => {
      if (err) console.error(err);

      res.render("profile.ejs", {
        user: result.rows[0],
        successMessage: "Saved successfully!"
      });
    });

  } catch (err) {
    console.error("FULL ERROR:", err);
    res.send(err.message);
  }
});

app.get("/wishlist", async (req, res) => {
  if (!req.user) {
    return res.redirect("/login");
  }

  try {
    const userResult = await db.query(
      "SELECT customer_id FROM customers WHERE email = $1",
      [req.user.email]
    );

    if (userResult.rows.length === 0) {
      return res.redirect("/login");
    }

    const customer_id = userResult.rows[0].customer_id;

    const wishlistResult = await db.query(
      `SELECT b.*
       FROM wishlist w
       JOIN books b ON w.book_id = b.id
       WHERE w.customer_id = $1`,
      [customer_id]
    );

    res.render("wishlist", {
      books: wishlistResult.rows
    });

  } catch (err) {
    console.error("Error fetching wishlist:", err.message);
    res.status(500).send("Error fetching wishlist: " + err.message);
  }
});

app.post("/wishlist/add/:book_id", async (req, res) => {
  if (!req.user) {
    return res.status(401).json({ success: false, message: "Not logged in" });
  }

  const book_id = req.params.book_id;

  try {
    const userResult = await db.query(
      "SELECT customer_id FROM customers WHERE email = $1",
      [req.user.email]
    );

    if (userResult.rows.length === 0) {
      return res.status(401).json({ success: false, message: "User not found" });
    }

    const customer_id = userResult.rows[0].customer_id;

    await db.query(
      `INSERT INTO wishlist (customer_id, book_id)
       VALUES ($1, $2)
       ON CONFLICT (customer_id, book_id) DO NOTHING`,
      [customer_id, book_id]
    );

    res.json({ success: true, message: "Book added to wishlist" });

  } catch (err) {
    console.error("Error adding to wishlist:", err.message);
    res.status(500).json({ success: false, message: err.message });
  }
});


app.post("/wishlist/remove/:book_id", async (req, res) => {
  if (!req.user) {
    return res.status(401).json({ success: false, message: "Not logged in" });
  }

  const book_id = req.params.book_id;

  try {
    const userResult = await db.query(
      "SELECT customer_id FROM customers WHERE email = $1",
      [req.user.email]
    );

    if (userResult.rows.length === 0) {
      return res.status(401).json({ success: false, message: "User not found" });
    }

    const customer_id = userResult.rows[0].customer_id;

    await db.query(
      `DELETE FROM wishlist WHERE customer_id = $1 AND book_id = $2`,
      [customer_id, book_id]
    );

    res.json({ success: true, message: "Book removed from wishlist" });
  } catch (err) {
    console.error("Error removing from wishlist:", err.message);
    res.status(500).json({ success: false, message: err.message });
  }
});


app.get("/bookCategories", async (req, res) => {
  const category = req.query.category;
  const result = await db.query("SELECT * FROM books WHERE category = $1", [category]);
  let booksInCategory = result.rows;

  if (req.user) {
    const wishlistResult = await db.query(
      "SELECT book_id FROM wishlist WHERE customer_id = $1",
      [req.user.customer_id]
    );

    const wishlistIds = wishlistResult.rows.map(row => row.book_id);

    booksInCategory = booksInCategory.map(book => ({
      ...book,
      inWishlist: wishlistIds.includes(book.id)
    }));
  }

  res.render("CategoryPage", {
    category: category,
    books: booksInCategory,
  });
});

app.get("/book/:book_id", async (req, res) => {
  const book_id = req.params.book_id;
  const result = await db.query("SELECT * FROM books WHERE id = $1", [book_id]);
  const TheBook = result.rows[0];

  res.render("bookDetails.ejs", {
    book: TheBook,
  });
});

app.get("/searchBooks", async (req, res) => {
  const category = req.query.category;
  const title = req.query.title || "";

  const result = await db.query(
    "SELECT * FROM books WHERE category = $1 AND title ILIKE $2",
    [category, `${title}%`]
  );

  let books = result.rows;

  if (req.user) {
    const wishlistResult = await db.query(
      "SELECT book_id FROM wishlist WHERE customer_id = $1",
      [req.user.customer_id]
    );
    const wishlistIds = wishlistResult.rows.map(row => row.book_id);

    books = books.map(book => ({
      ...book,
      inWishlist: wishlistIds.includes(book.id)
    }));
  }

  res.json(books);
});



// ----------------- Cart -----------------

app.get("/cart", async (req, res) => {
  if (!req.user) return res.redirect("/login");

  try {
    let orderResult = await db.query(
      `SELECT * FROM orders
       WHERE customer_id = $1
       ORDER BY order_date DESC LIMIT 1`,
      [req.user.customer_id]
    );

    let order;
    if (orderResult.rows.length === 0) {
      const newOrder = await db.query(
        "INSERT INTO orders (customer_id, total_price) VALUES ($1, $2) RETURNING *",
        [req.user.customer_id, 0]
      );
      order = newOrder.rows[0];
    } else {
      order = orderResult.rows[0];
    }

    const itemsResult = await db.query(
      `SELECT oi.*, b.title, b.price AS book_price, b.author
       FROM order_items oi
       JOIN books b ON oi.book_id = b.id
       WHERE oi.order_id = $1`,
      [order.id]
    );

    let total_price = itemsResult.rows.reduce(
      (sum, item) => sum + parseFloat(item.price),
      0
    );

    res.render("cart.ejs", { cart: itemsResult.rows, total_price });
  } catch (err) {
    console.error(err);
    res.send("Error loading cart.");
  }
});

app.post("/cart/:book_id", async (req, res) => {
  if (!req.user) return res.redirect("/login");

  try {
    const book_id = req.params.book_id;

    let orderResult = await db.query(
      "SELECT * FROM orders WHERE customer_id = $1 ORDER BY order_date DESC LIMIT 1",
      [req.user.customer_id]
    );

    let order;
    if (orderResult.rows.length === 0) {
      const newOrder = await db.query(
        "INSERT INTO orders (customer_id, total_price) VALUES ($1, $2) RETURNING *",
        [req.user.customer_id, 0]
      );
      order = newOrder.rows[0];
    } else {
      order = orderResult.rows[0];
    }

    const bookResult = await db.query("SELECT * FROM books WHERE id = $1", [book_id]);
    const book = bookResult.rows[0];


    const existingItem = await db.query(
      "SELECT * FROM order_items WHERE order_id = $1 AND book_id = $2 LIMIT 1",
      [order.id, book.id]
    );

    if (existingItem.rows.length > 0) {
      await db.query(
        "UPDATE order_items SET quantity = quantity + 1, price = price + $1 WHERE id = $2",
        [parseFloat(book.price), existingItem.rows[0].id]
      );
    } else {

      await db.query(
        "INSERT INTO order_items (order_id, book_id, quantity, price) VALUES ($1, $2, 1, $3)",
        [order.id, book.id, parseFloat(book.price)]
      );
    }

    await db.query(
      "UPDATE orders SET total_price = total_price + $1 WHERE id = $2",
      [parseFloat(book.price), order.id]
    );

    res.redirect("/cart");
  } catch (err) {
    console.error(err);
    res.send("Error adding book to cart.");
  }
});

app.post("/cart/remove/:book_id", async (req, res) => {
  if (!req.user) return res.redirect("/login");

  try {
    const book_id = req.params.book_id;

    let orderResult = await db.query(
      "SELECT * FROM orders WHERE customer_id = $1 ORDER BY order_date DESC LIMIT 1",
      [req.user.customer_id]
    );

    if (orderResult.rows.length === 0) return res.redirect("/cart");
    const order = orderResult.rows[0];

    const itemResult = await db.query(
      "SELECT * FROM order_items WHERE order_id = $1 AND book_id = $2 LIMIT 1",
      [order.id, book_id]
    );

    if (itemResult.rows.length === 0) return res.redirect("/cart");
    const item = itemResult.rows[0];

    if (item.quantity > 1) {
      await db.query(
        "UPDATE order_items SET quantity = quantity - 1, price = price - $1 WHERE id = $2",
        [parseFloat(item.price) / item.quantity, item.id]
      );
    } else {
      await db.query("DELETE FROM order_items WHERE id = $1", [item.id]);
    }

    await db.query(
      "UPDATE orders SET total_price = total_price - $1 WHERE id = $2",
      [parseFloat(item.price) / item.quantity, order.id]
    );

    res.redirect("/cart");
  } catch (err) {
    console.error(err);
    res.send("Error removing book from cart.");
  }
});

app.get("/bestSeller" ,async (req , res) =>{
    const quantity = await db.query(`
      SELECT book_id, SUM(quantity) AS total_sold
      FROM order_items
      GROUP BY book_id
      ORDER BY total_sold DESC
      LIMIT 20
    `);
  const bookIds = quantity.rows.map(row => row.book_id);

    // Fetch book details
  const books = await db.query(
  "SELECT * FROM books WHERE id = ANY($1::int[])",[bookIds]);
  res.render("bestSellers.ejs", { books: books.rows });
})

// ----------------- Info Pages -----------------

function isAdmin(req, res, next) {
  if (!req.isAuthenticated()) {
    return res.redirect("/login");
  }

  if (!req.user.is_admin) {
    return res.status(403).send("Access denied for Admin Dashboard");
  }

  next();
}

app.get(adminPath, isAdmin, async (req, res) => {
  const result = await db.query("SELECT * FROM books order by id desc");
  const books = result.rows;
  res.render("admin.ejs", { books: books });
});

app.get("/edit/:book_id", isAdmin , async (req, res) => {
  const book_id = req.params.book_id;
  const result = await db.query("SELECT * FROM books WHERE id = $1", [book_id]);
  const theBook = result.rows[0];
  res.render("editBook.ejs", { book: theBook });
});


app.post("/edit/:book_id", isAdmin, async (req, res) => {
  try {
    const book_id = req.params.book_id;
    const { title, author, price, category, language, year, description } = req.body;

    await db.query(
      `UPDATE books
       SET title = $1,
           author = $2,
           price = $3,
           category = $4,
           language = $5,
           year = $6,
           description = $7
       WHERE id = $8`,
      [title, author, price, category, language, year, description, book_id]
    );

    res.redirect(adminPath);
  } catch (err) {
    console.error("Error updating book:", err);
    res.status(500).send("Internal server error");
  }
});

app.get("/delete/:book_id", isAdmin, async (req, res) => {
    const book_id = req.params.book_id;
    await db.query("DELETE FROM books WHERE id = $1", [book_id]);
    res.redirect(adminPath);
});

app.post("/add-book", isAdmin, upload.single("image"), async (req, res) => {
  try {
    const { title, author, price, category, year, language, description } = req.body;
    const image = req.file ? `/assets/img/${req.file.filename}` : null;

    const priceNum = parseFloat(price);
    const yearNum = parseInt(year);

    await db.query(
      `INSERT INTO books (title, author, price, category, year, language, description, cover)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [title, author, priceNum, category, yearNum, language, description, image]
    );

    res.redirect(adminPath);
  } catch (err) {
    console.error("Error adding book:", err);
    res.status(500).send("Error adding book: " + err.message);
  }
});
// ----------------- Info Pages -----------------

app.get("/about", (req, res) => {
  res.render("About.ejs");
});

app.get("/contact", (req, res) => {
  res.render("Contact.ejs", { query: req.query });
});

app.post("/contact", async (req, res) => {
  const { name, email, message } = req.body;

  try {
    await db.query(
      "INSERT INTO messages (name, email, message) VALUES ($1, $2, $3)",
      [name, email, message]
    );

    res.redirect("/contact?success=true");
  } catch (err) {
    console.error(err);
    res.send("Error sending message.");
  }
});

// ----------------- Passport Strategies -----------------
passport.use(
  "local",
  new Strategy(
    {
      usernameField: "email",
      passwordField: "password"
    },
    async function verify(username, password, cb) {
      try {
        const result = await db.query(
          "SELECT * FROM customers WHERE email = $1",
          [username]
        );

        if (result.rows.length === 0) {
          return cb(null, false);
        }

        const user = result.rows[0];
        const valid = await bcrypt.compare(password, user.password);

        if (valid) return cb(null, user);
        else return cb(null, false);
      } catch (err) {
        console.error("Local login error:", err);
        return cb(err);
      }
    }
  )
);

passport.use(
  "google",
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: "http://localhost:3000/auth/google/secrets",
      userProfileURL: "https://www.googleapis.com/oauth2/v3/userinfo",
    },
    async (accessToken, refreshToken, profile, cb) => {
      try {
        console.log(profile);

        const result = await db.query("SELECT * FROM customers WHERE email = $1", [
          profile.email,
        ]);

        let user;
        if (result.rows.length === 0) {
          const newUser = await db.query(
            "INSERT INTO customers (email, first_name, last_name, phone_number, password) VALUES ($1, $2, $3, $4, $5) RETURNING *",
            [profile.email, profile.given_name, profile.family_name, null, profile.id]
          );

          user = newUser.rows[0];
          user.isNewUser = true;
        } else {
          user = result.rows[0];
          user.isNewUser = false;
        }

        return cb(null, user);
      } catch (err) {
        return cb(err);
      }
    }
  )
);

passport.serializeUser((user, cb) => {
  cb(null, user);
});

passport.deserializeUser((user, cb) => {
  cb(null, user);
});

// ----------------- Server -----------------

app.listen(port, () => {
  console.log(`Server running on http://localhost:${port}`);
});