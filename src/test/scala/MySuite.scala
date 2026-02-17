package org.pwharned

import org.pwharned.parser._
import org.pwharned.ast.{given, _}

class ParserTest extends munit.FunSuite:

  test("parse simple CREATE TABLE") {
    val grammarText = scala.io.Source.fromResource("grammars/ddl.peg").mkString
    val grammar = parseGrammarFile(grammarText)
    println(s"Grammar has ${grammar.rules.size} rules: ${grammar.rules.keys.mkString(", ")}")

    val sql = "CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(100) NOT NULL )"
    println(s"Input: $sql")

    val result = parsePeg(grammar, sql)

    result match
      case Result.Ok(next, value) =>
        println(s"Parsed value: $value") // DEBUG: see what we got

        // Option 1: Use expectAs (throws on error)
        val createTable = value.expectAs[DdlStatement.CreateTable]

        assertEquals(createTable.name.name, "users")
        assertEquals(createTable.columns.size, 2)
        assertEquals(createTable.columns(0).name.name, "id")
        assertEquals(createTable.columns(0).dataType, DataType.Int())
        assertEquals(createTable.columns(0).constraints.size, 1)
        assertEquals(createTable.columns(1).name.name, "name")
        assertEquals(createTable.columns(1).dataType, DataType.Varchar(Some(100)))
        assertEquals(createTable.columns(1).nullable, false)

      case Result.Fail(msg, pos) =>
        fail(s"Parse failed at $pos: $msg")
  }

  // Alternative: Explicit Either handling
  test("parse simple CREATE TABLE with Either handling") {
    val grammarText = scala.io.Source.fromResource("grammars/ddl.peg").mkString
    val grammar = parseGrammarFile(grammarText)

    val sql = "CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(100) NOT NULL )"
    val result = parsePeg(grammar, sql)

    result match
      case Result.Ok(next, value) =>
        // Option 2: Explicit Either handling
        summon[Extractor[DdlStatement.CreateTable]].extract(value) match
          case Right(createTable) =>
            assertEquals(createTable.name.name, "users")
            assertEquals(createTable.columns.size, 2)
            assertEquals(createTable.columns(0).name.name, "id")
            assertEquals(createTable.columns(1).name.name, "name")

          case Left(error) =>
            fail(s"Extraction failed: ${error.message}")

      case Result.Fail(msg, pos) =>
        fail(s"Parse failed at $pos: $msg")
  }

  // Option 3: Using extractAs and fold
  test("parse simple CREATE TABLE with fold") {
    val grammarText = scala.io.Source.fromResource("grammars/ddl.peg").mkString
    val grammar = parseGrammarFile(grammarText)

    val sql = "CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(100) NOT NULL )"
    val result = parsePeg(grammar, sql)

    result match
      case Result.Ok(next, value) =>
        value
          .extractAs[DdlStatement.CreateTable]
          .fold(
            error => fail(s"Extraction failed: ${error.message}"),
            createTable => {
              assertEquals(createTable.name.name, "users")
              assertEquals(createTable.columns.size, 2)
            }
          )

      case Result.Fail(msg, pos) =>
        fail(s"Parse failed at $pos: $msg")
  }

  // Option 3: Using extractAs and fold
  test("parse simple select from TABLE with fold") {
    val grammarText = scala.io.Source.fromResource("grammars/select.peg").mkString
    val grammar = parseGrammarFile(grammarText)
    println(grammar)

    val sql = "select id from users".toUpperCase()
    val result = parsePeg(grammar, sql)

    result match
      case Result.Ok(next, value) =>
        value
          .extractAs[SelectStatement.Select]
          .fold(
            error => fail(s"Extraction failed: ${error.message}"),
            select => {
              println(select)
            }
          )

      case Result.Fail(msg, pos) =>
        fail(s"Parse failed at $pos: $msg")
  }
