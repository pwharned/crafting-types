// File: Main.scala
package org.pwharned
import org.pwharned.macros.Macros.typedQuery
import org.pwharned.parser.validateSelect
import java.sql.ResultSet
import org.pwharned.macros.SimpleMacro
@main def run(): Unit =
  case class User(name: String, age: Int)

  // Constructor with named arguments
  val userOfOption = HkdFor[User, Option](
    name = Some("Alice"),
    age = Some(30)
  )

  // Field access with proper types!
  val name = userOfOption.name
  val age: Option[Int] = userOfOption.age

  println(s"User: name=$name, age=$age")

  val extractor = typedQuery("SELECT email FROM users")
  val rs: ResultSet = ???
  val result = extractor(rs) // Type: (Int, String)
  case class Email(email: Option[String])
  import scala.deriving.Mirror
  def fromTuple[A](tuple: Tuple)(using m: Mirror.ProductOf[A]): A = m.fromProduct(tuple)
  val email: Email = fromTuple(result)
