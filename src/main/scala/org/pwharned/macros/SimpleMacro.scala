package org.pwharned.macros
import scala.quoted.*

object SimpleMacro:
  transparent inline def getMapper(inline schema: String): Any =
    ${ getMapperImpl('schema) }

  def getMapperImpl(schema: Expr[String])(using Quotes): Expr[Any] =
    import quotes.reflect.*

    // Simulate logic: "i" -> Int, "s" -> String
    val types = schema.valueOrAbort.split(",").toList.map {
      case "i" => TypeRepr.of[Int]
      case "s" => TypeRepr.of[String]
      case _   => TypeRepr.of[Any]
    }

    // Build the Tuple Type: (Int, String, ...)
    val tupleType = types.foldRight(TypeRepr.of[EmptyTuple]) { (tpe, acc) =>
      TypeRepr.of[*:].appliedTo(List(tpe, acc))
    }

    tupleType.asType match
      case '[t] =>
        // We return a lambda. The compiler will "see" that it returns 't'
        '{ (input: String) =>
          // In a real macro, you'd parse the input here
          val result = (1, "hello")
          result.asInstanceOf[t]
        }
