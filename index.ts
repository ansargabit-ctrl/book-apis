import express from "express"
import dotenv from "dotenv"
import pool from "./data.ts"
import bcrypt from "bcryptjs"
import jwt from "jsonwebtoken"
import {z} from "zod"
import type { Request, Response, NextFunction } from "express";
dotenv.config()


const app = express()
app.use(express.json())

function generateToken(id:number,role:string){
    return jwt.sign({id,role},process.env.JWT_SECRET!,{expiresIn:"30d"})
}
function middleware(req:Request,res:Response,next:NextFunction) {
    const auth = req.headers.authorization
    if(!auth) {
        return res.status(403).json("authorization required")
    }
    const token = auth.split(" ")[1]
    const decoded =jwt.verify(token,process.env.JWT_SECRET!)
    req.user = decoded
    next()
}
function isAdmin(req:Request,res:Response,next:NextFunction){
    if(req.user.role !== "admin") {
        return res.status(403).json({message:"dont have acces"})
    }
    next()
}
app.get("/",(req,res)=>{
    return res.send("server is working")
})
app.post("/api/register",async(req,res)=>{
    try {
        const {name,phone,email,password} = req.body
        if (!name || !phone || !email || !password) {
            return res.status(400).json({message:"please fill in required fields"})
        }
        const vald = z.string().email().safeParse(email)
        if(!vald.success) {
            return res.status(400).json({message:"incorrect email format"})
        }
        const ifExists = await pool.query("SELECT * FROM users WHERE email=$1 OR phone=$2",[email,phone])
        if (ifExists.rows.length > 0) {
            return res.status(422).json({message:"the user with this email already exists"})
        }
        const hashed = await bcrypt.hash(password,10)
        const newUser = await pool.query("INSERT INTO users (name,phone,email,password) VALUES ($1,$2,$3,$4) RETURNING id,name,role",[name,phone,email,hashed] )
        const user = newUser.rows[0]
        const token = generateToken(user.id,user.role)

        return res.json({user,token})
    } catch (err) {
        console.log(err)
        return res.status(500).json()
    }
})

app.post("/api/login",async(req,res)=>{
    try {
        const {emailOrphone,password} = req.body
        if (!emailOrphone || !password) {
            return res.status(400).json({message:"bad request"})
        }
        let userPool:any
        if(emailOrphone.includes("@")) {
            const vald = z.string().email().safeParse(emailOrphone)
            if (!vald.success){
                return res.status(400).json({message:"invalid email format"})
            }
            userPool = await pool.query("SELECT * FROM users WHERE email=$1",[emailOrphone])
        } else {
            userPool = await pool.query("SELECT * FROM users WHERE phone=$1",[emailOrphone])
        }
        if(userPool.rows.length === 0) {
            return res.status(404).json({message:"the user with this email or phone doesnt exist"})
        }
        const isValid = await bcrypt.compare(password,userPool.rows[0].password)
        if(!isValid) {
            return res.status(400).json({message:"invaild credentials"})
        }
        const token = generateToken(userPool.rows[0].id,userPool.rows[0].role)
        return res.json({data:{name:userPool.rows[0].name,id:userPool.rows[0].id},token})
    } catch(err){
        console.log(err)
        return res.status(500).json({message:"something went wrong"})
    }
})
app.get("/me",middleware,async(req,res)=>{
    try {
        const userId = req.user.id
        const personalInfo = await pool.query("SELECT id,name,email,phone,role FROM users WHERE id=$1",[userId])
        return res.status(500).json({data:personalInfo.rows[0]})
    } catch(err) {
        console.log(err)
        return res.status(500).json({message:"something went wrong"})
    }
})
app.post("/book",middleware,async(req,res)=>{
    try {
        const {author,name,quantity} = req.body
        if(!author || !name || !quantity) {
            return res.status(400).json({message:"bad request"})
        }
        const newBook = await pool.query("INSERT INTO books (author,name,quantity) VALUES($1,$2,$3) RETURNING *",[author,name,quantity])
        return res.status(200).json({newBook})
    } catch (err) {
        console.log(err)
        return res.status(500).json({message:"something went wrong"})
    }
})
app.get("/api/books",middleware,async(req,res)=>{
    try {
        const {search} = req.query
        if (search) {
            const books = await pool.query("SELECT * FROM books WHERE name ILIKE($1)",[search])
            if(books.rows.length ===0) {
                return res.status(404).json({message:"nothing found"})
            }
            return res.status(200).json({book:books.rows[0]})
        }
        const books = await pool.query("SELECT * FROM books")
        return res.json({books:books.rows})
    } catch (err) {
        console.log(err)
        return res.status(500).json({message:"something went wrong"})
    }
})
app.delete("/api/books/:id",middleware,async(req,res)=>{
    try {
        const bookId = req.params.id
        const deletedBook = await pool.query("DELETE FROM books WHERE id=$1 RETURNING *",[bookId])
        return res.status(200).json({book:deletedBook.rows[0]})
    } catch (err) {
        console.log(err)
        return res.status(500).json({message:"soomething went wrong"})
    }
})
app.put("/api/books/:id",middleware,async(req,res)=>{
    try {
        const {name,author} = req.body
        let query = 'UPDATE books'
        const bookId = req.params.id
        const changes = []
        const values = []
        let i = 1
        if(name) {
            changes.push(`name=$${i++}`)
            values.push(name)
        }
        if(author) {
            changes.push(`author=$${i++}`)
            values.push(author)
        }
        if (changes.length === 0) {
            return res.status(400).json({message:"nothing to change"})
        }
        const result = query + changes.join(", ") + `WHERE id=$${i++} RETURNING *`
        values.push(bookId)
        const final = await pool.query(result,values)
        return res.json(final.rows[0])
    } catch (err) {
        console.log(err)
        return res.status(500).json({message:"something went wrong"})
    }
})

app.post("/book/debt/:id",middleware,async(req,res)=>{
    try {
        const bookId = req.params.id
        
    } catch (err) {
        console.log(err)
        return res.status(500).json({message:"something went wrong"})
    }
})



const port = process.env.PORT
app.listen(port,()=>{
    console.log(`server is running on http://localhost:${port}`)
})
///dont forget to add isADmin for authrorised requests