package org.pwharned.ast

import org.pwharned.parser._
import Traverse._

/** Type-driven extractors for DDL domain types Each given defines how to construct a domain type from ParseValue
  */

// Basic domain types
given Extractor[Identifier] with
  def extract(pv: ParseValue): Either[ExtractionError, Identifier] =
    pv match
      case ParseValue.Named("identifier", AnyText(text)) =>
        val quoted = text.startsWith("\"") || text.startsWith("`")
        val clean = text.stripPrefix("\"").stripPrefix("`").stripSuffix("\"").stripSuffix("`")
        Right(Identifier(clean, quoted))
      case AnyText(text) =>
        // Direct text node (fallback)
        val quoted = text.startsWith("\"") || text.startsWith("`")
        val clean = text.stripPrefix("\"").stripPrefix("`").stripSuffix("\"").stripSuffix("`")
        Right(Identifier(clean, quoted))
      case _ =>
        Left(ExtractionError(s"Expected identifier node", pv))

given Extractor[DataType] with
  def extract(pv: ParseValue): Either[ExtractionError, DataType] =
    pv match
      case ParseValue.Named("dataType", content) =>
        content match
          case AnyText(text) =>
            text.toUpperCase match
              case "INT" | "INTEGER" => Right(DataType.Int())
              case "BIGINT"          => Right(DataType.BigInt())
              case "SMALLINT"        => Right(DataType.SmallInt())
              case "TEXT"            => Right(DataType.Text())
              case "VARCHAR" => {
                val length = allNamed("INT_LIT")(content).headOption
                  .flatMap(AnyText.unapply)
                  .flatMap(s => scala.util.Try(s.toInt).toOption)

                Right(DataType.Varchar(length))
              }
              case "BOOLEAN"   => Right(DataType.Bool())
              case "TIMESTAMP" => Right(DataType.Timestamp())
              case other       => Left(throw new RuntimeException(s"Found unknown datatype: $other"))

          case _ =>
            Left(ExtractionError(s"Unknown data type structure", content))

      case _ =>
        Left(ExtractionError(s"Expected dataType node", pv))

given Extractor[DefaultValue] with
  def extract(pv: ParseValue): Either[ExtractionError, DefaultValue] =
    pv match
      case ParseValue.Named("defaultValue", AnyText(text)) =>
        text.toUpperCase match
          case "CURRENT_TIMESTAMP" => Right(DefaultValue.CurrentTimestamp())
          case "CURRENT_DATE"      => Right(DefaultValue.CurrentDate())
          case "NULL"              => Right(DefaultValue.Null())
          case literal             => Right(DefaultValue.LiteralValue(literal))
      case _ =>
        Left(ExtractionError("Expected defaultValue node", pv))

given Extractor[ColumnConstraint] with
  def extract(pv: ParseValue): Either[ExtractionError, ColumnConstraint] =
    pv match
      case ParseValue.Named("columnConstraints", content) =>
        content match
          case AnyText(text) =>
            text.toUpperCase match
              case "PRIMARY" => Right(ColumnConstraint.PrimaryKey())
              case "UNIQUE"  => Right(ColumnConstraint.Unique())
              case other     => Left(ExtractionError(s"Unknown constraint: $other", pv))
          case _ =>
            Left(ExtractionError("Expected constraint keyword", content))
      case _ =>
        Left(ExtractionError("Expected columnConstraints node", pv))

given Extractor[ColumnDef] with
  def extract(pv: ParseValue): Either[ExtractionError, ColumnDef] =
    pv match
      case ParseValue.Named("columnDef", content) =>
        for
          // Find required nodes
          nameNode <- findNamed("identifier")(content)
            .toRight(ExtractionError("Missing column name in columnDef", content))
          dataTypeNode <- findNamed("dataType")(content)
            .toRight(ExtractionError("Missing data type in columnDef", content))

          // Extract using type-specific extractors
          name <- summon[Extractor[Identifier]].extract(nameNode)
          dataType <- summon[Extractor[DataType]].extract(dataTypeNode)

          // Extract optional parts
          nullable = findNamed("notNull")(content).isEmpty

          defaultValue <- findNamed("defaultValue")(content)
            .map(summon[Extractor[DefaultValue]].extract)
            .sequence

          // Extract all constraints
          constraintNodes = allNamed("columnConstraints")(content)
          constraints <- constraintNodes.extractAll[ColumnConstraint]
        yield ColumnDef(name, dataType, nullable, defaultValue, constraints)

      case _ =>
        Left(ExtractionError("Expected columnDef node", pv))

given Extractor[DdlStatement.CreateTable] with
  def extract(pv: ParseValue): Either[ExtractionError, DdlStatement.CreateTable] =
    // Unwrap outer wrappers
    val content = pv match
      case ParseValue.Named("ddlStmt", inner) => inner
      case ParseValue.Choice(selected)        => selected
      case other                              => other

    content match
      case ParseValue.Named("createTable", tableContent) =>
        for
          // Find table name (first identifier in the tree)
          tableNameNode <- allNamed("identifier")(tableContent).headOption
            .toRight(ExtractionError("Missing table name in CREATE TABLE", tableContent))

          // Find column list
          columnListNode <- findNamed("columnDefList")(tableContent)
            .toRight(ExtractionError("Missing column list in CREATE TABLE", tableContent))

          // Extract table name
          tableName <- summon[Extractor[Identifier]].extract(tableNameNode)

          // Extract all columns
          columnNodes = allNamed("columnDef")(columnListNode)
          columns <- columnNodes.extractAll[ColumnDef]

          // Optional IF NOT EXISTS flag
          ifNotExists = findNamed("ifNotExists")(tableContent).isDefined
        yield DdlStatement.CreateTable(
          name = tableName,
          columns = columns,
          tableConstraints = Nil, // TODO: implement table constraints
          ifNotExists = ifNotExists
        )

      case _ =>
        Left(ExtractionError("Expected createTable node", content))

// Placeholder for other DDL statements
given Extractor[DdlStatement.CreateIndex] with
  def extract(pv: ParseValue): Either[ExtractionError, DdlStatement.CreateIndex] =
    Left(ExtractionError("CREATE INDEX not yet implemented", pv))

given Extractor[DdlStatement.AlterTable] with
  def extract(pv: ParseValue): Either[ExtractionError, DdlStatement.AlterTable] =
    Left(ExtractionError("ALTER TABLE not yet implemented", pv))
