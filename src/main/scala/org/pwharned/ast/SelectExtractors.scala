package org.pwharned.ast

import org.pwharned.parser._
import org.pwharned.parser.Traverse._

// ============================================================================
// SELECT Statement Extractors
// ============================================================================
given Extractor[SelectStatement.Select] with
  def extract(pv: ParseValue): Either[ExtractionError, SelectStatement.Select] =
    pv match
      // Handle the top-level wrapped case
      case ParseValue.Named("selectStmt", content) =>
        extractSelectStmt(content)

      // Already unwrapped
      case other =>
        extractSelectStmt(other)

  private def extractSelectStmt(content: ParseValue): Either[ExtractionError, SelectStatement.Select] =
    content match
      case ParseValue.Seq(parts) =>
        for
          // Required: selectList
          selectListNode <- findNamed("selectList")(content)
            .toRight(ExtractionError("Missing selectList", content))
          selectClause <- summon[Extractor[SelectClause]].extract(selectListNode)

          // Optional clauses
          fromClause <- findNamed("fromClause")(content)
            .map(summon[Extractor[FromClause]].extract)
            .sequence

          whereClause <- findNamed("whereClause")(content)
            .map(summon[Extractor[WhereClause]].extract)
            .sequence

          groupByClause <- findNamed("groupByClause")(content)
            .map(summon[Extractor[GroupByClause]].extract)
            .sequence

          havingClause <- findNamed("havingClause")(content)
            .map(summon[Extractor[HavingClause]].extract)
            .sequence

          orderByClause <- findNamed("orderByClause")(content)
            .map(summon[Extractor[OrderByClause]].extract)
            .sequence

          limitClause <- findNamed("limitClause")(content)
            .map(summon[Extractor[LimitClause]].extract)
            .sequence

          offsetClause <- findNamed("offsetClause")(content)
            .map(summon[Extractor[OffsetClause]].extract)
            .sequence
        yield SelectStatement.Select(
          ctes = Nil,
          selectClause = selectClause,
          from = fromClause,
          where = whereClause,
          groupBy = groupByClause,
          having = havingClause,
          orderBy = orderByClause,
          limit = limitClause,
          offset = offsetClause
        )

      case _ =>
        Left(ExtractionError(s"Expected Seq in selectStmt, got ${content.getClass.getSimpleName}", content))
given Extractor[SelectClause] with
  def extract(pv: ParseValue): Either[ExtractionError, SelectClause] =
    pv match
      case ParseValue.Named("selectList", content) =>
        // Check for STAR
        if findNamed("STAR")(content).isDefined then Right(SelectClause.SelectItems(List(SelectItem.Wildcard()), distinct = false))
        else
          // Extract all selectItem nodes
          val itemNodes = allNamed("selectItem")(content)
          itemNodes.extractAll[SelectItem].map { items =>
            SelectClause.SelectItems(items, distinct = false)
          }

      case _ =>
        Left(ExtractionError("Expected selectList node", pv))

given Extractor[SelectItem] with
  def extract(pv: ParseValue): Either[ExtractionError, SelectItem] =
    pv match
      case ParseValue.Named("selectItem", ParseValue.Seq(parts)) =>
        for
          exprNode <- findNamed("expr")(pv)
            .toRight(ExtractionError("Missing expr in selectItem", pv))
          expr <- summon[Extractor[Expr]].extract(exprNode)

          // Optional alias
          alias <- findNamed("asAlias")(pv)
            .flatMap(node => findNamed("identifier")(node))
            .map(summon[Extractor[Identifier]].extract)
            .sequence
        yield SelectItem.Expression(expr, alias)

      case _ =>
        Left(ExtractionError("Expected selectItem node", pv))

// ============================================================================
// Expression Extractors
// ============================================================================

given Extractor[Expr] with
  def extract(pv: ParseValue): Either[ExtractionError, Expr] =
    pv match
      case ParseValue.Named("expr", content) =>
        // expr delegates to orExpr
        findNamed("orExpr")(content)
          .orElse(Some(content))
          .toRight(ExtractionError("Missing expression content", pv))
          .flatMap(extractExprNode)

      case ParseValue.Named(name, content) if name.endsWith("Expr") =>
        extractExprNode(pv)

      case _ =>
        extractExprNode(pv)

  private def extractExprNode(pv: ParseValue): Either[ExtractionError, Expr] =
    pv match
      // Binary operations (OR, AND, comparison, arithmetic)
      case ParseValue.Named(nodeName, ParseValue.Seq(parts)) if nodeName.matches(".*(or|and|comparison|additive|multiplicative)Expr") =>
        extractBinaryOp(pv, parts)

      // Unary operations
      case ParseValue.Named("unaryExpr", ParseValue.Seq(parts)) =>
        extractUnaryExpr(parts)

      // Primary expressions
      case ParseValue.Named("primaryExpr", content) =>
        extractPrimaryExpr(content)

      // Column reference
      case ParseValue.Named("columnRef", content) =>
        extractColumnRef(content)

      // Qualified column (table.column)
      case ParseValue.Named("qualifiedColumn", ParseValue.Seq(parts)) =>
        val identifiers = allNamed("identifier")(pv)
        if identifiers.size >= 2 then
          for
            table <- summon[Extractor[Identifier]].extract(identifiers(0))
            column <- summon[Extractor[Identifier]].extract(identifiers(1))
          yield Expr.Column(column, Some(table))
        else Left(ExtractionError("Expected table.column format", pv))

      // Literals
      case ParseValue.Named("literal", content) =>
        extractLiteral(content)

      // Function call
      case ParseValue.Named("functionCall", content) =>
        extractFunctionCall(content)

      // CASE expression
      case ParseValue.Named("caseExpr", content) =>
        extractCaseExpr(content)

      // Subquery
      case ParseValue.Named("subquery", content) =>
        findNamed("selectStmt")(content)
          .toRight(ExtractionError("Missing selectStmt in subquery", content))
          .flatMap(summon[Extractor[SelectStatement.Select]].extract)
          .map(Expr.Subquery(_))

      case _ =>
        Left(ExtractionError(s"Unknown expression type", pv))

  private def extractBinaryOp(pv: ParseValue, parts: List[ParseValue]): Either[ExtractionError, Expr] =
    // Get all expression nodes and operators
    val exprNodes = parts.filter {
      case ParseValue.Named(name, _) if name.endsWith("Expr") => true
      case _                                                  => false
    }

    val opNodes = parts.filter {
      case ParseValue.Named(name, _) if name.endsWith("Op") => true
      case _                                                => false
    }

    if exprNodes.isEmpty then Left(ExtractionError("No expressions in binary operation", pv))
    else if exprNodes.size == 1 then
      // No operator, just pass through the single expression
      extractExprNode(exprNodes.head)
    else
      // Build left-associative binary operations
      for
        exprs <- exprNodes.extractAll[Expr]
        ops <- opNodes.map(extractOperator).traverse
        result <- buildBinaryChain(exprs, ops)
      yield result

  private def buildBinaryChain(exprs: List[Expr], ops: List[BinaryOperator]): Either[ExtractionError, Expr] =
    if exprs.size != ops.size + 1 then Left(ExtractionError(s"Mismatched expressions and operators: ${exprs.size} exprs, ${ops.size} ops", ParseValue.Empty()))
    else
      Right(exprs.tail.zip(ops).foldLeft(exprs.head) { case (left, (right, op)) =>
        Expr.BinaryOp(left, op, right)
      })

  private def extractOperator(pv: ParseValue): Either[ExtractionError, BinaryOperator] =
    pv match
      case ParseValue.Named(name, content) =>
        AnyText.unapply(content).orElse(AnyText.unapply(pv)) match
          case Some(op) =>
            op.toUpperCase match
              case "OR"        => Right(BinaryOperator.Or)
              case "AND"       => Right(BinaryOperator.And)
              case "="         => Right(BinaryOperator.Equal)
              case "!=" | "<>" => Right(BinaryOperator.NotEqual)
              case "<"         => Right(BinaryOperator.LessThan)
              case "<="        => Right(BinaryOperator.LessThanOrEqual)
              case ">"         => Right(BinaryOperator.GreaterThan)
              case ">="        => Right(BinaryOperator.GreaterThanOrEqual)
              case "LIKE"      => Right(BinaryOperator.Like)
              case "IN"        => Right(BinaryOperator.In)
              case "IS"        => Right(BinaryOperator.Is)
              case "+"         => Right(BinaryOperator.Add)
              case "-"         => Right(BinaryOperator.Subtract)
              case "*"         => Right(BinaryOperator.Multiply)
              case "/"         => Right(BinaryOperator.Divide)
              case "%"         => Right(BinaryOperator.Modulo)
              case other       => Left(ExtractionError(s"Unknown operator: $other", pv))
          case None => Left(ExtractionError("No operator text found", pv))
      case _ => Left(ExtractionError("Expected operator node", pv))

  private def extractUnaryExpr(parts: List[ParseValue]): Either[ExtractionError, Expr] =
    val unaryOpNode = findNamed("unaryOp")(ParseValue.Seq(parts))
    val primaryNode = findNamed("primaryExpr")(ParseValue.Seq(parts))

    primaryNode match
      case Some(primary) =>
        val primaryExpr = extractPrimaryExpr(primary)
        unaryOpNode match
          case Some(opNode) =>
            for
              expr <- primaryExpr
              op <- extractUnaryOperator(opNode)
            yield Expr.UnaryOp(op, expr)
          case None =>
            primaryExpr
      case None =>
        Left(ExtractionError("Missing primaryExpr in unaryExpr", ParseValue.Seq(parts)))

  private def extractUnaryOperator(pv: ParseValue): Either[ExtractionError, UnaryOperator] =
    AnyText.unapply(pv) match
      case Some("NOT") => Right(UnaryOperator.Not)
      case Some("-")   => Right(UnaryOperator.Negate)
      case other       => Left(ExtractionError(s"Unknown unary operator: $other", pv))

  private def extractPrimaryExpr(pv: ParseValue): Either[ExtractionError, Expr] =
    // Try each possibility
    findNamed("literal")(pv)
      .map(extractLiteral)
      .orElse(findNamed("functionCall")(pv).map(extractFunctionCall))
      .orElse(findNamed("caseExpr")(pv).map(extractCaseExpr))
      .orElse(findNamed("columnRef")(pv).map(extractColumnRef))
      .orElse(findNamed("expr")(pv).map(this.extract)) // Parenthesized expression
      .orElse(findNamed("subquery")(pv).map { node =>
        findNamed("selectStmt")(node)
          .toRight(ExtractionError("Missing selectStmt in subquery", node))
          .flatMap(summon[Extractor[SelectStatement.Select]].extract)
          .map(Expr.Subquery(_))
      })
      .getOrElse(Left(ExtractionError("Unknown primary expression", pv)))

  private def extractColumnRef(pv: ParseValue): Either[ExtractionError, Expr] =
    findNamed("qualifiedColumn")(pv) match
      case Some(qualNode) =>
        val identifiers = allNamed("identifier")(qualNode)
        if identifiers.size >= 2 then
          for
            table <- summon[Extractor[Identifier]].extract(identifiers(0))
            column <- summon[Extractor[Identifier]].extract(identifiers(1))
          yield Expr.Column(column, Some(table))
        else Left(ExtractionError("Expected table.column format", qualNode))

      case None =>
        findNamed("identifier")(pv)
          .toRight(ExtractionError("Missing identifier in columnRef", pv))
          .flatMap(summon[Extractor[Identifier]].extract)
          .map(id => Expr.Column(id))

  private def extractLiteral(pv: ParseValue): Either[ExtractionError, Expr] =
    findNamed("stringLiteral")(pv).flatMap(AnyText.unapply) match
      case Some(s) =>
        val cleaned = s.stripPrefix("'").stripSuffix("'")
        Right(Expr.Literal(LiteralValue.StringLit(cleaned)))
      case None =>
        findNamed("intLiteral")(pv).orElse(findNamed("INT_LIT")(pv)).flatMap(AnyText.unapply) match
          case Some(i) =>
            Right(Expr.Literal(LiteralValue.IntLit(i.toLong)))
          case None =>
            findNamed("decimalLiteral")(pv).orElse(findNamed("DECIMAL_LIT")(pv)).flatMap(AnyText.unapply) match
              case Some(d) =>
                Right(Expr.Literal(LiteralValue.DecimalLit(BigDecimal(d))))
              case None =>
                findNamed("booleanLiteral")(pv).flatMap(AnyText.unapply) match
                  case Some("TRUE")  => Right(Expr.Literal(LiteralValue.BoolLit(true)))
                  case Some("FALSE") => Right(Expr.Literal(LiteralValue.BoolLit(false)))
                  case _ =>
                    if findNamed("nullLiteral")(pv).isDefined then Right(Expr.Literal(LiteralValue.NullLit()))
                    else Left(ExtractionError("Unknown literal type", pv))

  private def extractFunctionCall(pv: ParseValue): Either[ExtractionError, Expr] =
    for
      nameNode <- findNamed("identifier")(pv)
        .toRight(ExtractionError("Missing function name", pv))
      name <- summon[Extractor[Identifier]].extract(nameNode)

      argsNode = findNamed("functionArgs")(pv)
      distinct = argsNode.flatMap(findNamed("DISTINCT")).isDefined

      argExprs <- argsNode match
        case Some(node) =>
          val exprNodes = allNamed("expr")(node)
          exprNodes.extractAll[Expr]
        case None =>
          Right(Nil)
    yield Expr.FunctionCall(name, argExprs, distinct)

  private def extractCaseExpr(pv: ParseValue): Either[ExtractionError, Expr] =
    val operand = findNamed("caseOperand")(pv)
      .flatMap(findNamed("expr"))
      .map(this.extract)
      .sequence

    val whenNodes = allNamed("whenClause")(pv)
    val elseNode = findNamed("elseClause")(pv)
      .flatMap(findNamed("expr"))
      .map(this.extract)
      .sequence

    for
      op <- operand
      whenClauses <- whenNodes.map(extractWhenClause).traverse
      elseExpr <- elseNode
    yield Expr.CaseExpr(op, whenClauses, elseExpr)

  private def extractWhenClause(pv: ParseValue): Either[ExtractionError, WhenClause] =
    val exprNodes = allNamed("expr")(pv)
    if exprNodes.size >= 2 then
      for
        condition <- this.extract(exprNodes(0))
        result <- this.extract(exprNodes(1))
      yield WhenClause(condition, result)
    else Left(ExtractionError("WHEN clause needs condition and result", pv))

// ============================================================================
// FROM Clause Extractors
// ============================================================================

given Extractor[FromClause] with
  def extract(pv: ParseValue): Either[ExtractionError, FromClause] =
    pv match
      case ParseValue.Named("fromClause", content) =>
        val tableNodes = allNamed("tableRef")(content)
        tableNodes.extractAll[TableSource].map(FromClause.Tables(_))
      case _ =>
        Left(ExtractionError("Expected fromClause node", pv))

given Extractor[TableSource] with
  def extract(pv: ParseValue): Either[ExtractionError, TableSource] =
    pv match
      case ParseValue.Named("tableRef", content) =>
        for
          nameNode <- allNamed("identifier")(content).headOption
            .toRight(ExtractionError("Missing table name", content))
          name <- summon[Extractor[Identifier]].extract(nameNode)

          alias <- findNamed("tableAlias")(content)
            .flatMap(node => allNamed("identifier")(node).headOption)
            .map(summon[Extractor[Identifier]].extract)
            .sequence
        yield TableSource.Table(name, alias)
      case _ =>
        Left(ExtractionError("Expected tableRef node", pv))

// ============================================================================
// Other Clause Extractors
// ============================================================================

given Extractor[WhereClause] with
  def extract(pv: ParseValue): Either[ExtractionError, WhereClause] =
    pv match
      case ParseValue.Named("whereClause", content) =>
        findNamed("expr")(content)
          .toRight(ExtractionError("Missing expr in WHERE clause", content))
          .flatMap(summon[Extractor[Expr]].extract)
          .map(WhereClause(_))
      case _ =>
        Left(ExtractionError("Expected whereClause node", pv))

given Extractor[GroupByClause] with
  def extract(pv: ParseValue): Either[ExtractionError, GroupByClause] =
    pv match
      case ParseValue.Named("groupByClause", content) =>
        val exprNodes = allNamed("expr")(content)
        exprNodes.extractAll[Expr].map(GroupByClause(_))
      case _ =>
        Left(ExtractionError("Expected groupByClause node", pv))

given Extractor[HavingClause] with
  def extract(pv: ParseValue): Either[ExtractionError, HavingClause] =
    pv match
      case ParseValue.Named("havingClause", content) =>
        findNamed("expr")(content)
          .toRight(ExtractionError("Missing expr in HAVING clause", content))
          .flatMap(summon[Extractor[Expr]].extract)
          .map(HavingClause(_))
      case _ =>
        Left(ExtractionError("Expected havingClause node", pv))

given Extractor[OrderByClause] with
  def extract(pv: ParseValue): Either[ExtractionError, OrderByClause] =
    pv match
      case ParseValue.Named("orderByClause", content) =>
        val itemNodes = allNamed("orderByItem")(content)
        itemNodes.extractAll[OrderByItem].map(OrderByClause(_))
      case _ =>
        Left(ExtractionError("Expected orderByClause node", pv))

given Extractor[OrderByItem] with
  def extract(pv: ParseValue): Either[ExtractionError, OrderByItem] =
    pv match
      case ParseValue.Named("orderByItem", content) =>
        for
          exprNode <- findNamed("expr")(content)
            .toRight(ExtractionError("Missing expr in ORDER BY item", content))
          expr <- summon[Extractor[Expr]].extract(exprNode)

          direction = findNamed("orderDirection")(content)
            .flatMap(AnyText.unapply)
            .map(_.toUpperCase) match
            case Some("DESC") => OrderDirection.Desc
            case _            => OrderDirection.Asc

          nullsOrder = findNamed("nullsOrder")(content)
            .flatMap(node => findNamed("nullsPosition")(node))
            .flatMap(AnyText.unapply)
            .map(_.toUpperCase) match
            case Some("FIRST") => Some(NullsOrder.First)
            case Some("LAST")  => Some(NullsOrder.Last)
            case _             => None
        yield OrderByItem(expr, direction, nullsOrder)
      case _ =>
        Left(ExtractionError("Expected orderByItem node", pv))

given Extractor[LimitClause] with
  def extract(pv: ParseValue): Either[ExtractionError, LimitClause] =
    pv match
      case ParseValue.Named("limitClause", content) =>
        findNamed("intLiteral")(content)
          .orElse(findNamed("INT_LIT")(content))
          .flatMap(AnyText.unapply)
          .toRight(ExtractionError("Missing integer in LIMIT", content))
          .flatMap(s => scala.util.Try(s.toLong).toEither.left.map(_ => ExtractionError(s"Invalid integer: $s", content)))
          .map(LimitClause(_))
      case _ =>
        Left(ExtractionError("Expected limitClause node", pv))

given Extractor[OffsetClause] with
  def extract(pv: ParseValue): Either[ExtractionError, OffsetClause] =
    pv match
      case ParseValue.Named("offsetClause", content) =>
        findNamed("intLiteral")(content)
          .orElse(findNamed("INT_LIT")(content))
          .flatMap(AnyText.unapply)
          .toRight(ExtractionError("Missing integer in OFFSET", content))
          .flatMap(s => scala.util.Try(s.toLong).toEither.left.map(_ => ExtractionError(s"Invalid integer: $s", content)))
          .map(OffsetClause(_))
      case _ =>
        Left(ExtractionError("Expected offsetClause node", pv))
