
from pydantic import BaseModel, Field, ConfigDict


class SearchInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    query: str = Field(min_length=1, max_length=200)
    limit: int = Field(default=10, ge=1, le=20)


class PageInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    page_id: str = Field(min_length=32, max_length=36)


class CreatePageInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    parent_page_id: str = Field(min_length=32, max_length=36)
    title: str = Field(min_length=1, max_length=100)
    content: str = Field(min_length=1, max_length=2000)


class UpdatePageInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    page_id: str = Field(min_length=32, max_length=36)
    new_title: str = Field(min_length=1, max_length=100)
