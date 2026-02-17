// In package org.pwharned.macros (or similar)
package org.pwharned.macros
import scala.quoted.*
import java.sql.ResultSet
import org.pwharned.parser.Result
import org.pwharned.ast.SelectStatement
import org.pwharned.ast.given
import org.pwharned.ast.DdlStatement
import org.pwharned.ast.ColumnDef
import org.pwharned.ast.FromClause
import org.pwharned.ast.TableSource
import org.pwharned.ast.SelectClause
import org.pwharned.ast.SelectItem
import org.pwharned.parser._
import org.pwharned.ast.DataType
import java.io.InputStream
import java.io.File
import java.io.FileInputStream
object Macros:
  def loadFromResources(path: String): String = {
    val is: InputStream = Option(
      this.getClass.getClassLoader.getResourceAsStream(path)
    ) match {
      case Some(resourceStream) => resourceStream
      case None =>
        val file = new File(path)
        if (!file.exists()) {
          throw new RuntimeException(
            s"CSV file not found in resources or file system: $path"
          )
        }
        new FileInputStream(file)
    }

    val src = scala.io.Source.fromInputStream(is, "UTF-8")
    try src.mkString
    finally src.close()
  }
  transparent inline def typedQuery(inline sql: String) =
    ${ typedQueryImpl('sql) }

  def typedQueryImpl(sqlExpr: Expr[String])(using Quotes): Expr[Any] = {
    import quotes.reflect.*

    // --- Parse SQL + DDL exactly as you already do ---
    inline def ddl = loadFromResources("src/main/resources/ddl/users.ddl").mkString
    inline def ddlGrammarString = loadFromResources("src/main/resources/grammars/ddl.peg").mkString
    inline def sqlGrammar = loadFromResources("src/main/resources/grammars/select.peg").mkString

    val sql = sqlExpr.valueOrAbort

    val ddlGrammar = parseGrammarFile(ddlGrammarString)
    val table = parsePeg(ddlGrammar, ddl) match
      case Result.Ok(next, tree) if next.atEnd =>
        tree.extractAs[DdlStatement.CreateTable] match
          case Right(table) => table
          case Left(error) =>
            report.errorAndAbort(s"Failed to extract DDL: ${error.message}")
      case Result.Ok(next, _) =>
        report.errorAndAbort(s"DDL parsing incomplete at position ${next.pos}")
      case Result.Fail(msg, pos) =>
        report.errorAndAbort(s"DDL parsing failed at $pos: $msg")

    val selectGrammar = parseGrammarFile(sqlGrammar)
    val selectStmt = parsePeg(selectGrammar, sql) match
      case Result.Ok(next, tree) if next.atEnd =>
        tree.extractAs[SelectStatement.Select] match
          case Right(stmt) => stmt
          case Left(error) =>
            report.errorAndAbort(s"Failed to extract SELECT: ${error.message}")
      case Result.Ok(next, _) =>
        report.errorAndAbort(s"SELECT parsing incomplete at position ${next.pos}")
      case Result.Fail(msg, pos) =>
        report.errorAndAbort(s"SELECT parsing failed at $pos: $msg")

    val columns = analyzeSelect(selectStmt, table)

    // ------------------------------------------------------------
    // 1. Build the TYPE LIST as TypeRepr (not Type)
    // ------------------------------------------------------------
    val types: List[TypeRepr] =
      columns.map { (_, col) =>
        col.dataType match
          case DataType.Int() =>
            if col.nullable then TypeRepr.of[Option[Int]] else TypeRepr.of[Int]

          case DataType.Varchar(_) | DataType.Text() =>
            if col.nullable then TypeRepr.of[Option[String]] else TypeRepr.of[String]

          case other =>
            report.errorAndAbort(s"Unsupported data type: $other")
      }

    // ------------------------------------------------------------
    // 2. Build the TUPLE TYPE using nested (A, B)
    // ------------------------------------------------------------

    val tupleType = types.foldRight(TypeRepr.of[EmptyTuple]) { (tpe, acc) =>
      TypeRepr.of[*:].appliedTo(List(tpe, acc))
    }

    tupleType.asType match
      case '[t] =>
        '{ (rs: ResultSet) =>
          ${
            // Map each column to an Expr that uses the 'rs' from the lambda above
            val getterExprs: List[Expr[Any]] = columns.map { (name, col) =>
              val nameExpr = Expr(name)
              col.dataType match
                case DataType.Int() =>
                  if col.nullable then
                    '{
                      val v = rs.getInt($nameExpr)
                      if rs.wasNull() then Option.empty[Int] else Some(v)
                    }
                  else '{ rs.getInt($nameExpr) }
                case DataType.Varchar(_) | DataType.Text() =>
                  if col.nullable then '{ Option(rs.getString($nameExpr)) }
                  else '{ rs.getString($nameExpr) }
                case other =>
                  report.errorAndAbort(s"Unsupported data type: $other")
            }
            // Expr.ofTupleFromSeq converts List[Expr[Any]] -> Expr[(T1, T2, ...)]
            // We then cast it to 't' to ensure the compiler sees the refined type
            Expr.ofTupleFromSeq(getterExprs).asExprOf[t]
          }
        }.asExprOf[ResultSet => t]
  }
// Phase 4: Generate typed extractor

private def analyzeSelect(
    stmt: SelectStatement.Select,
    table: DdlStatement.CreateTable
)(using Quotes): List[(String, ColumnDef)] =
  import quotes.reflect.*

  // For now, require FROM clause to match the table
  stmt.from match
    case None =>
      report.errorAndAbort("SELECT requires FROM clause")
    case Some(FromClause.Tables(sources)) =>
      sources match
        case List(TableSource.Table(tableName, _, _)) =>
          if tableName.normalized != table.name.normalized then
            report.errorAndAbort(
              s"Table mismatch: SELECT references '${tableName.name}' but DDL defines '${table.name.name}'"
            )
        case _ =>
          report.errorAndAbort("Only single table queries supported for now")

  // Analyze SELECT items
  stmt.selectClause match
    case SelectClause.SelectItems(items, _) =>
      items.flatMap {
        case SelectItem.Wildcard(_) =>
          // Expand * to all columns
          table.columns.map(col => (col.name.name, col))

        case SelectItem.Expression(org.pwharned.ast.Expr.Column(colName, tableQualifier, _), alias) =>
          // Verify table qualifier if present
          tableQualifier.foreach { tq =>
            if tq.normalized != table.name.normalized then
              report.errorAndAbort(
                s"Table qualifier '${tq.name}' doesn't match '${table.name.name}'"
              )
          }

          // Look up column
          table.columns.find(_.name.normalized == colName.normalized) match
            case Some(col) =>
              val effectiveName = alias.map(_.name).getOrElse(colName.name)
              List((effectiveName, col))
            case None =>
              report.errorAndAbort(
                s"Column '${colName.name}' not found in table '${table.name.name}'"
              )

        case other =>
          report.errorAndAbort(s"Unsupported SELECT item: expressions/functions not yet implemented")
      }
