const express = require("express");
const mongoose = require("mongoose");
const app = express();
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
app.use(express.json());

const SECRET_KEY = "abcdefghijklmnopqrstuvwxyz";
mongoose
  .connect("mongodb://localhost:27017/Auth")
  .then(() => console.log("MongoDB is connected successfully...!"))
  .catch((err) => console.log("Failed to connect Database"));

const AuthSchema = new mongoose.Schema({
  name: String,
  email: String,
  password: String,
  createdAt: Date,
});

const AuthModel = mongoose.model("Auth", AuthSchema);

app.post("/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;
    const ExistingUser = await AuthModel.findOne({ email });
    if (ExistingUser) {
      res
        .status(200)
        .json({ success: true, message: "User Already Registered...!" });
    } else {
      const hashpassword = await bcrypt.hash(password, 10);
      const NewUser = new AuthModel({
        name,
        email,
        password: hashpassword,
        createdAt: Date.now(),
      });
      await NewUser.save();
      res
        .status(201)
        .json({
          success: true,
          message: `${name} Registered Successfully...!`,
          data: NewUser,
        });
    }
  } catch (err) {
    res.status(400).json({ success: false, message: `Error Occured ${err}` });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const ExistingUser = await AuthModel.findOne({ email });
    if (ExistingUser) {
      const isMatch = await bcrypt.compare(password, ExistingUser.password);
      if (isMatch) {
        const token = jwt.sign(
          { id: ExistingUser._id, email: ExistingUser.email },
          SECRET_KEY,
          { expiresIn: "1h" }
        );
        res
          .status(200)
          .json({ success: true, message: "Login Success", token });
      } else {
        res
          .status(200)
          .json({ success: false, message: "Invalid Credentials...!" });
      }
    } else {
      res
        .status(200)
        .json({ success: false, message: `${email} not Registered...!` });
    }
  } catch (err) {
    res.status(400).json({ success: false, message: `Error Occured ${err}` });
  }
});

app.get("/", async (req, res) => {
  const ShowAll = await AuthModel.find();
  if (ShowAll.length === 0) {
    res.status(200).json({ success: false, message: "No Data Found...!" });
  } else {
    res.status(200).json({ success: true, data: ShowAll });
  }
});

const VerifyToken = (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader) {
      res.status(400).json({ success: false, message: "Token is Missing...!" });
    } else {
      const token = authHeader.split(" ")[1];
      jwt.verify(token, SECRET_KEY, (err, decode) => {
        if (err) {
          res
            .status(400)
            .json({ success: false, message: "Token Expired...!" });
        } else {
          req.user = decode;
          next();
        }
      });
    }
  } catch (err) {
    res
      .status(500)
      .json({ success: false, message: "Something went wrong...!" });
  }
};

app.get("/verify", async (req, res) => {
  try {
    const user = await AuthModel.findById(req.user.id).select("-password");
    if (!user) {
      res.status(400).json({ success: false, message: "No User Found" });
    } else {
      res
        .status(200)
        .json({ success: true, message: "Data Fetched...!", data: user });
    }
  } catch (err) {
    res
      .status(500)
      .json({ success: false, message: "Something went wrong...!" });
  }
});

const PORT = 4040;
app.listen(PORT, () => console.log("Port Running...!"));
